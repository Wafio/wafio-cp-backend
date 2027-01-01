package handlers

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// GetConfig returns the eBPF firewall configuration from the desired state.
//
//	GET /api/ebpf/config?agent_id=<uuid>
func (h *HostPolicyHandler) GetConfig(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if s.Config != nil {
		return c.JSON(s.Config)
	}
	// Fall back to status snapshot for backwards compatibility.
	if cfgData := h.reportedFirewall(c.Context(), agentID).Config; cfgData != nil {
		c.Set("Content-Type", "application/json")
		return c.Send(cfgData)
	}
	return c.JSON(fiber.Map{})
}

// firewallReport is what the agent last said about its firewall.
type firewallReport struct {
	Running    *bool           `json:"running"`
	DownReason string          `json:"down_reason"`
	Config     json.RawMessage `json:"config"`
}

// reportedFirewall returns the last report of the agent, empty when there is none.
func (h *HostPolicyHandler) reportedFirewall(ctx context.Context, agentID string) (r firewallReport) {
	if h.Repo == nil || h.Repo.EBPF == nil {
		return r
	}
	payload, _, err := h.Repo.EBPF.LatestStatus(ctx, agentID)
	if err != nil {
		return r
	}
	var wrapper struct {
		EBPF json.RawMessage `json:"ebpf"`
	}
	if json.Unmarshal(payload, &wrapper) == nil {
		_ = json.Unmarshal(wrapper.EBPF, &r)
	}
	return r
}

// applyConfigUpdate puts a new firewall config into the stored state. The
// stored state is normalised first: one saved dormant (allow mode with geo
// off and an old acknowledgement, written before normalizeGeoState
// existed) must not re-enter allow mode when the new config turns geo back
// on; writeState normalises the result again.
func applyConfigUpdate(s *ebpfDesiredState, cfg hostpolicy.FullConfigAPI) {
	normalizeGeoState(s)
	s.Config = &cfg
}

// minMaxPayloadBytes is the lowest packet limit a save accepts: a full packet of an Ethernet network has
// 1,480 bytes after its IPv4 header. A lower stored value stays as it is.
const minMaxPayloadBytes = 1500

// checkPacketLimit refuses a new packet limit that cuts normal connections. The stored one passes.
func checkPacketLimit(limit uint32, stored *hostpolicy.FullConfigAPI) error {
	if limit == 0 || limit >= minMaxPayloadBytes || stored != nil && stored.Global.MaxPayloadBytes == limit {
		return nil
	}
	return fmt.Errorf("max_payload_bytes must be 0 (no limit) or at least %d: it is the size of one packet, and a smaller limit cuts normal connections, SSH included", minMaxPayloadBytes)
}

// checkEnforce refuses to start dropping packets with a packet limit that cuts normal connections. A host that
// enforces already keeps its settings.
func checkEnforce(cfg hostpolicy.FullConfigAPI, stored *hostpolicy.FullConfigAPI) error {
	enforces := func(g hostpolicy.GlobalConfigAPI) bool { return g.Enabled && !g.MonitorOnly }
	limit := cfg.Global.MaxPayloadBytes
	if limit == 0 || limit >= minMaxPayloadBytes || !enforces(cfg.Global) || stored != nil && enforces(stored.Global) {
		return nil
	}
	return fmt.Errorf("set max_payload_bytes to 0 (no limit) or at least %d before the host enforces: with %d new SSH connections would fail", minMaxPayloadBytes, limit)
}

// checkRateWindow refuses a new limit that comes to no whole packet in a window, which stops every new
// connection. The stored one passes. The formula is the one of the agent.
func checkRateWindow(rate hostpolicy.RateConfigAPI, stored *hostpolicy.FullConfigAPI) error {
	window := rate.WindowMs
	if window == 0 {
		window = 1000
	}
	var old hostpolicy.RateConfigAPI
	if stored != nil {
		old = stored.Rate
	}
	for _, l := range []struct {
		name                         string
		limit, burst, oldMax, oldBst uint32
	}{
		{"max_pps", rate.MaxPPS, rate.BurstPPS, old.MaxPPS, old.BurstPPS},
		{"max_bps", rate.MaxBPS, 0, old.MaxBPS, 0},
		{"max_syn_pps", rate.MaxSynPPS, rate.BurstSyn, old.MaxSynPPS, old.BurstSyn},
	} {
		same := stored != nil && l.limit == l.oldMax && l.burst == l.oldBst && rate.WindowMs == old.WindowMs
		if l.limit == 0 || same {
			continue
		}
		if inWindow := uint64(l.limit) * window / 1000; l.name == "max_bps" && inWindow < minMaxPayloadBytes {
			return fmt.Errorf("max_bps comes to %d bytes in a window of %d ms, less than one packet of %d bytes: use a larger number or a longer window", inWindow, window, minMaxPayloadBytes)
		} else if inWindow+uint64(l.burst) == 0 {
			return fmt.Errorf("%s comes to 0 in a window of %d ms, which would stop every new connection: use a larger number or a longer window", l.name, window)
		}
	}
	return nil
}

// PutConfig updates the eBPF firewall config in the desired state and pushes it
// to the agent via gRPC.
//
//	PUT /api/ebpf/config
func (h *HostPolicyHandler) PutConfig(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var cfg hostpolicy.FullConfigAPI
	if err := json.Unmarshal(c.Body(), &cfg); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid config body", "code": "BAD_REQUEST"})
	}
	// The agent refuses the whole bundle over a value its maps cannot hold
	// (and port-scan thresholds above the dataplane limit never detected):
	// refuse it here, before it is stored.
	if err := hostpolicy.ValidateRateConfig(cfg.Rate); err != nil {
		return invalidInput(c, "INVALID_CONFIG", err)
	}
	if err := hostpolicy.ValidatePortScanConfig(cfg.PortScan); err != nil {
		return invalidInput(c, "INVALID_CONFIG", err)
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	// Without stored settings the page shows, and sends back, those the agent reported.
	before := s.Config
	if before == nil {
		if raw := h.reportedFirewall(c.Context(), agentID).Config; raw != nil {
			before = &hostpolicy.FullConfigAPI{}
			if json.Unmarshal(raw, before) != nil {
				before = nil
			}
		}
	}
	if err := cmp.Or(checkPacketLimit(cfg.Global.MaxPayloadBytes, before), checkEnforce(cfg, before), checkRateWindow(cfg.Rate, before)); err != nil {
		return invalidInput(c, "INVALID_CONFIG", err)
	}
	wasAllow := s.GeoMode == hostpolicy.GeoModeAllow
	applyConfigUpdate(s, cfg)
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	firewallUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: firewallUserID,
		Action: repository.AuditFirewallConfigUpdated, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"config": cfg},
	})
	// Geo switched off while in allow mode: the mode went back to block
	// (normalizeGeoState), which is a geo change of its own.
	if wasAllow && s.GeoMode != hostpolicy.GeoModeAllow {
		_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
			ProjectID: projectID, ActorUserID: firewallUserID,
			Action: repository.AuditFirewallGeoUpdated, TargetType: "agent", TargetID: agentID,
			IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
			MetadataJSON: map[string]any{"mode": hostpolicy.GeoModeBlock, "previous_mode": hostpolicy.GeoModeAllow,
				"reason": "geo filtering disabled", "allow_acknowledged": false},
		})
	}
	return jsonWithWarnings(c, cfg, warnings)
}

// desiredListPage answers a desired-state IP list with one page of it:
// ?limit= (≤ 1000; omitted = up to 1000) and ?offset=. "count" is the number
// of entries in this response, "total" the number of unexpired entries.
func desiredListPage[T any](c fiber.Ctx, items []T) error {
	page := parsePage(c, maxBlocklistLimit)
	out := pageOf(items, page)
	return c.JSON(fiber.Map{"entries": out, "count": len(out), "total": len(items), "limit": page.Limit, "offset": page.Offset})
}
