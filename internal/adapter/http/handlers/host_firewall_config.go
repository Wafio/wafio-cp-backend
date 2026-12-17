package handlers

import (
	"encoding/json"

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
	payload, _, serr := h.Repo.EBPF.LatestStatus(c.Context(), agentID)
	if serr != nil {
		return c.JSON(fiber.Map{})
	}
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal(payload, &wrapper); err == nil {
		if inner, ok := wrapper["ebpf"]; ok {
			var ebpfObj map[string]json.RawMessage
			if err := json.Unmarshal(inner, &ebpfObj); err == nil {
				if cfgData, ok := ebpfObj["config"]; ok {
					c.Set("Content-Type", "application/json")
					return c.Send(cfgData)
				}
			}
		}
	}
	return c.JSON(fiber.Map{})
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
