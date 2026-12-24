package handlers

import (
	"cmp"
	"encoding/json"
	"math"
	"slices"
	"strconv"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// ListPortPolicies returns port policies from the desired state.
//
//	GET /api/ebpf/port-policies?agent_id=<uuid>
func (h *HostPolicyHandler) ListPortPolicies(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if s.PortPolicies == nil {
		s.PortPolicies = []hostpolicy.PortPolicyAPI{}
	}
	cfg := s.PortPolicyConfig
	if cfg == nil {
		cfg = &hostpolicy.PortPolicyConfigAPI{Enabled: false, DefaultIngress: "allow", DefaultEgress: "allow"}
	}
	features := h.agentFirewallFeatures(c.Context(), c.Params("id"), agentID)
	return c.JSON(fiber.Map{
		"policies":                       s.PortPolicies,
		"config":                         cfg,
		"count":                          len(s.PortPolicies),
		"other_protocols_supported":      slices.Contains(features, hostpolicy.PortPolicyFeatureOtherProtocols),
		"control_plane_egress_supported": slices.Contains(features, hostpolicy.PortPolicyFeatureControlPlaneEgress),
		"control_plane_port":             cmp.Or(h.ControlPlanePort, hostpolicy.DefaultControlPlanePort),
	})
}

// AddPortPolicy adds a port policy to the desired state and pushes to agent.
//
//	POST /api/ebpf/port-policies
func (h *HostPolicyHandler) AddPortPolicy(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	// Flexible parser: single object, bare array, or {"policies":[...]}
	var policies []hostpolicy.PortPolicyAPI
	body := c.Body()
	if len(body) > 0 {
		// Try {"policies":[...]}
		var wrapper struct {
			Policies []hostpolicy.PortPolicyAPI `json:"policies"`
		}
		if err := json.Unmarshal(body, &wrapper); err == nil && len(wrapper.Policies) > 0 {
			policies = wrapper.Policies
		} else if err := json.Unmarshal(body, &policies); err != nil {
			// Try single object
			var single hostpolicy.PortPolicyAPI
			if err := json.Unmarshal(body, &single); err != nil {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid port policy"})
			}
			policies = []hostpolicy.PortPolicyAPI{single}
		}
	}
	if len(policies) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "at least one policy required"})
	}
	for i, p := range policies {
		if err := hostpolicy.ValidatePortPolicyRule(p); err != nil {
			return desiredStateWriteError(c, err)
		}
		policies[i] = hostpolicy.CanonicalPortPolicy(p)
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if err := addPortPolicies(s, policies); err != nil {
		return desiredStateWriteError(c, err)
	}
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	ppUserID, _ := c.Locals("user_id").(string)
	ports := make([]any, 0, len(policies))
	for _, p := range policies {
		ports = append(ports, map[string]any{"port": p.Port, "proto": p.Proto, "direction": p.Direction})
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: ppUserID,
		Action: repository.AuditFirewallPortPolicyAdded, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"policies": ports},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.PortPolicies)}, warnings)
}

// DeletePortPolicy removes a port policy from the desired state and pushes to agent.
//
//	DELETE /api/ebpf/port-policies
func (h *HostPolicyHandler) DeletePortPolicy(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		Port      uint16 `json:"port"`
		Proto     string `json:"proto"`
		Direction string `json:"direction"`
	}
	// Accept body or query params
	if len(c.Body()) > 0 {
		if err := json.Unmarshal(c.Body(), &req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid body"})
		}
	} else {
		if p, _ := strconv.Atoi(c.Query("port")); p > 0 && p <= math.MaxUint16 {
			req.Port = uint16(p)
		}
		req.Proto = c.Query("proto")
		req.Direction = c.Query("direction")
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	removePortPolicies(s, []hostpolicy.PortPolicyAPI{{Port: req.Port, Proto: req.Proto, Direction: req.Direction}})
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	ppDelUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: ppDelUserID,
		Action: repository.AuditFirewallPortPolicyRemoved, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"port": req.Port, "proto": req.Proto, "direction": req.Direction},
	})
	return jsonWithWarnings(c, fiber.Map{"status": "ok", "count": len(s.PortPolicies)}, warnings)
}

// GetPortPolicyConfig returns port policy config from the desired state.
//
//	GET /api/ebpf/port-policies/config
func (h *HostPolicyHandler) GetPortPolicyConfig(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if s.PortPolicyConfig != nil {
		return c.JSON(s.PortPolicyConfig)
	}
	return c.JSON(fiber.Map{"enabled": false, "default_ingress": "allow", "default_egress": "allow"})
}

// UpdatePortPolicyConfig updates the port policy config in the desired state and
// pushes to agent.
//
//	PUT /api/ebpf/port-policies/config
func (h *HostPolicyHandler) UpdatePortPolicyConfig(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var req struct {
		hostpolicy.PortPolicyConfigAPI
		OtherProtocolsIngress *string `json:"other_protocols_ingress"`
		OtherProtocolsEgress  *string `json:"other_protocols_egress"`
		ControlPlaneEgress    *string `json:"control_plane_egress"`
	}
	if err := json.Unmarshal(c.Body(), &req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid config body", "code": "BAD_REQUEST"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	cfg := req.PortPolicyConfigAPI
	var stored hostpolicy.PortPolicyConfigAPI
	if s.PortPolicyConfig != nil {
		stored = *s.PortPolicyConfig
	}
	cfg.OtherProtocolsIngress = otherProtocolsUpdate(req.OtherProtocolsIngress, stored.OtherProtocolsIngress)
	cfg.OtherProtocolsEgress = otherProtocolsUpdate(req.OtherProtocolsEgress, stored.OtherProtocolsEgress)
	// An update without the field keeps the stored value; a chosen any_process stays explicit.
	cfg.ControlPlaneEgress = *cmp.Or(req.ControlPlaneEgress, &stored.ControlPlaneEgress)
	s.PortPolicyConfig = &cfg
	warnings, err := h.writeState(c.Context(), agentID, projectID, s)
	if err != nil {
		return desiredStateWriteError(c, err)
	}
	ppCfgUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: ppCfgUserID,
		Action: repository.AuditFirewallPortCfgUpdated, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"enabled": cfg.Enabled, "default_ingress": cfg.DefaultIngress, "default_egress": cfg.DefaultEgress,
			"other_protocols_ingress": cmp.Or(cfg.OtherProtocolsIngress, hostpolicy.OtherProtocolsAllow),
			"other_protocols_egress":  cmp.Or(cfg.OtherProtocolsEgress, hostpolicy.OtherProtocolsAllow),
			"control_plane_egress":    cmp.Or(cfg.ControlPlaneEgress, hostpolicy.ControlPlaneEgressAnyProcess)},
	})
	return jsonWithWarnings(c, cfg, warnings)
}

// otherProtocolsUpdate is the value to store: an update without the field keeps the stored one,
// and allow is stored as absent.
func otherProtocolsUpdate(sent *string, stored string) string {
	switch {
	case sent == nil:
		return stored
	case *sent == hostpolicy.OtherProtocolsAllow:
		return ""
	}
	return *sent
}
