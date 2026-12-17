package handlers

import (
	"encoding/json"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ListBlocklist returns one page of the blocklist from the desired state.
// Expired entries are hidden; expiry is enforced by the agent and read
// requests do not mutate desired state.
//
//	GET /api/projects/:id/host/blocklist?agent_id=&limit=&offset=
func (h *HostPolicyHandler) ListBlocklist(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	return desiredListPage(c, prunedBlocklist(s.Blocklist))
}

// AddBlocklist adds IP entries to the desired blocklist and pushes to agent.
//
//	POST /api/ebpf/blocklist
func (h *HostPolicyHandler) AddBlocklist(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		Entries []hostpolicy.IPEntry `json:"entries"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil || len(req.Entries) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "entries required", "code": "BAD_REQUEST"})
	}
	for _, e := range req.Entries {
		if err := validateIPEntry(e.IP); err != nil {
			return invalidInput(c, "INVALID_IP", err)
		}
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if err := addBlocklist(s, req.Entries, time.Now().UTC()); err != nil {
		return ipListError(c, "blocklist", err)
	}
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	blAddUserID, _ := c.Locals("user_id").(string)
	addedIPs := make([]string, 0, len(req.Entries))
	for _, e := range req.Entries {
		addedIPs = append(addedIPs, e.IP)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: blAddUserID,
		Action: repository.AuditFirewallBlocklistAdded, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"ips": addedIPs},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.Blocklist)}, warnings)
}

// DELETE /api/ebpf/blocklist
func (h *HostPolicyHandler) DeleteBlocklist(c fiber.Ctx) error {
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
	removeBlocklist(s, entryIPs(req.Entries))
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	blDelUserID, _ := c.Locals("user_id").(string)
	removedIPs := make([]string, 0, len(req.Entries))
	for _, e := range req.Entries {
		removedIPs = append(removedIPs, e.IP)
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: blDelUserID,
		Action: repository.AuditFirewallBlocklistRemoved, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"ips": removedIPs},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.Blocklist)}, warnings)
}
