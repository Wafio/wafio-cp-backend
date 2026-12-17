package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ListEgressBlocklist returns one page of the egress blocklist from the
// desired state (expired entries hidden; see desiredListPage).
//
//	GET /api/projects/:id/host/egress-blocklist?agent_id=<uuid>&limit=&offset=
func (h *HostPolicyHandler) ListEgressBlocklist(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	return desiredListPage(c, prunedEgressBlocklist(s.EgressBlocklist))
}

// AddEgressBlocklist adds a single entry to the egress blocklist and pushes to agent.
//
//	POST /api/ebpf/egress-blocklist
func (h *HostPolicyHandler) AddEgressBlocklist(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		Entries []struct {
			IP    string `json:"ip"`
			TTLMs int64  `json:"ttl_ms"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil || len(req.Entries) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entries required"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	entries := make([]hostpolicy.IPEntry, 0, len(req.Entries))
	for _, r := range req.Entries {
		entries = append(entries, hostpolicy.IPEntry{IP: r.IP, TTLMs: r.TTLMs})
	}
	// IPv6 egress entries need a TC object that filters IPv6: the host
	// reports it in its status (egress_ipv6_supported); unknown = refused.
	added, err := addEgressBlocklist(s, entries, time.Now().UTC(), func() bool {
		return h.agentEgressIPv6Supported(c.Context(), agentID)
	})
	if errors.Is(err, errEgressIPv6Unsupported) {
		return invalidInput(c, "EGRESS_IPV6_UNSUPPORTED", err)
	}
	if err != nil {
		return ipListError(c, "egress blocklist", err)
	}
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	egAddUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: egAddUserID,
		Action: repository.AuditFirewallEgressAdded, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"count": added},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "added": added, "count": len(s.EgressBlocklist)}, warnings)
}

// DeleteEgressBlocklist removes an entry from the egress blocklist and pushes to agent.
//
//	DELETE /api/ebpf/egress-blocklist
func (h *HostPolicyHandler) DeleteEgressBlocklist(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		Entries []struct {
			IP string `json:"ip"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil || len(req.Entries) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entries required"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	removed := removeEgressBlocklist(s, entryIPs(req.Entries))
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	egDelUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: egDelUserID,
		Action: repository.AuditFirewallEgressRemoved, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"count": removed},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "removed": removed, "count": len(s.EgressBlocklist)}, warnings)
}

// agentEgressIPv6Supported reports whether the host's last status says its
// attached TC object filters IPv6 egress traffic (ebpf.Status
// EgressIPv6Supported). No status, or an unreadable one, is false.
func (h *HostPolicyHandler) agentEgressIPv6Supported(ctx context.Context, agentID string) bool {
	if h.Repo == nil || h.Repo.EBPF == nil {
		return false
	}
	raw, _, err := h.Repo.EBPF.LatestStatus(ctx, agentID)
	if err != nil {
		return false
	}
	return reportedEgressIPv6(raw)
}

// reportedEgressIPv6 reads egress_ipv6_supported from a stored status
// payload ({"ebpf": {...}}, or the bare status of older agents).
func reportedEgressIPv6(raw []byte) bool {
	var status struct {
		EgressIPv6Supported bool `json:"egress_ipv6_supported"`
		EBPF                *struct {
			EgressIPv6Supported bool `json:"egress_ipv6_supported"`
		} `json:"ebpf"`
	}
	if json.Unmarshal(raw, &status) != nil {
		return false
	}
	if status.EBPF != nil {
		return status.EBPF.EgressIPv6Supported
	}
	return status.EgressIPv6Supported
}

// hasIPv6Entry reports an IPv6 address, prefix or range among list entries.
func hasIPv6Entry(entries []string) bool {
	for _, e := range entries {
		if strings.Contains(e, ":") {
			return true
		}
	}
	return false
}
