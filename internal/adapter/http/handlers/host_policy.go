package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

type HostPolicyHandler struct {
	Repo        *repository.Repository
	GRPCSrv     GRPCPolicyPusher // optional; set in serve.go to enable gRPC policy push
	GeoEnricher GeoEnricher      // optional; used for GeoIP enrichment of top attacker IPs
	// GeoRanges: optional; the control plane's GeoIP country database, for
	// the geo capacity check at save (geoCapacityCheck).
	GeoRanges GeoRangeSource
	// ControlPlanePort is the agent gRPC port named in the egress Deny All
	// warning (server.agent_grpc_addr); 0 = 9090.
	ControlPlanePort uint16

	// analytics owns the Firewall analytics caches and warmer.
	analyticsOnce sync.Once
	analytics     *application.FirewallAnalytics
}

// validateIPEntry accepts a plain IP ("1.2.3.4"), CIDR ("1.2.3.0/24"),
// or dash-range ("1.2.3.1-1.2.3.50"). Returns an error for anything else.
func validateIPEntry(s string) error {
	_, err := hostpolicy.IPListPrefixes(s)
	return err
}

// ipListError answers a list that cannot be stored: 400 IP_LIST_FULL when it
// does not fit its map (the agent's maps never evict an operator entry to
// make room, so the change is refused here), INVALID_IP otherwise.
func ipListError(c fiber.Ctx, list string, err error) error {
	if errors.Is(err, hostpolicy.ErrIPListCapacity) {
		return writeClientError(c, "IP_LIST_FULL", fmt.Errorf("the %s is full: %w", list, err),
			"The list is full; remove entries or merge addresses into prefixes.")
	}
	return invalidInput(c, "INVALID_IP", err)
}

// validatePolicyIPs checks a whole list against its map: the agent stores
// prefixes natively, so capacity counts distinct prefixes: an IPv6 /64
// or an IPv4 /15 is one entry, a range its minimal CIDR cover.
func validatePolicyIPs(entries []string, capacity int) error {
	_, err := hostpolicy.CountIPListPrefixes(entries, capacity)
	return err
}

// pushPoliciesAfterChange triggers a gRPC push of all persisted trace policies
// for the given agent to any currently connected host agent stream.
// Called after Create/Update/Delete so changes take effect immediately.
func (h *HostPolicyHandler) pushPoliciesAfterChange(agentID string) {
	if h.GRPCSrv == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		agent, err := h.Repo.EBPF.GetAgentByID(ctx, agentID)
		if err != nil || agent == nil {
			return
		}
		h.GRPCSrv.PushTracePoliciesViaGRPC(agentID, agent.ProjectID)
	}()
}

// resolveProjectID extracts the project ID from ":id" route param and verifies
// the authenticated user owns the project.
func (h *HostPolicyHandler) resolveProjectID(c fiber.Ctx) (string, error) {
	projectID := c.Params("id")
	if projectID == "" {
		return "", newPublicError(fiber.StatusBadRequest, "BAD_REQUEST", "project id required")
	}
	if _, err := h.Repo.Project.GetByID(c.Context(), projectID); err != nil {
		return "", errProjectNotFound
	}
	return projectID, nil
}

// resolveAgentID turns ?agent_id= or ?host_id= into an agent id.
//
// Both come from the query string, so both are the caller's choice, and neither
// used to be checked against the project on the route. A member of any project
// could name another tenant's agent or host and every handler downstream --
// nineteen of them go through here -- would operate on it. That is a cross-tenant leak, in
// a resolver rather than a query.
//
// Cross-tenant misses return 404 rather than 403, per the project's rule: 403
// confirms the id exists.
func (h *HostPolicyHandler) resolveAgentID(c fiber.Ctx) (string, error) {
	return h.resolveTargetAgent(c, false)
}

// errHostTargetRequired: a write without ?agent_id= or ?host_id= in a project
// with more than one host agent. Reads still fall back to the most
// recently seen agent; a write must never land on whichever host reported
// last.
var errHostTargetRequired = newPublicError(fiber.StatusBadRequest, "HOST_TARGET_REQUIRED",
	"This project has more than one host. Name the host to change with agent_id or host_id.")

// resolveTargetAgent is resolveAgentID; write = true refuses the
// most-recently-seen fallback when the project has more than one host agent.
func (h *HostPolicyHandler) resolveTargetAgent(c fiber.Ctx, write bool) (string, error) {
	projectID, err := h.resolveProjectID(c)
	if err != nil {
		return "", err
	}
	if agentID := c.Query("agent_id"); agentID != "" {
		agent, err := h.Repo.EBPF.GetAgentByID(c.Context(), agentID)
		if err != nil || agent == nil || agent.ProjectID != projectID {
			return "", errAgentNotFound
		}
		return agentID, nil
	}
	// A host id may stand in for an agent id, so the frontend does not need a
	// separate resolution round-trip. It is scoped the same way.
	if hostID := c.Query("host_id"); hostID != "" {
		agents, err := h.Repo.EBPF.ListNonWAFAgentsByHostInProject(c.Context(), hostID, projectID)
		if err == nil && len(agents) > 0 {
			return agents[0].ID, nil
		}
		return "", errAgentNotFound
	}
	agents, err := h.Repo.EBPF.ListAgentsByProject(c.Context(), projectID)
	if err != nil {
		return "", &PublicError{Status: fiber.StatusInternalServerError, Code: "INTERNAL_ERROR", Message: "internal error", Cause: err}
	}
	return fallbackAgent(agents, write)
}

// fallbackAgent picks the agent for a request that named none: the most
// recently seen one (agents arrive in last_seen order), except that a write
// in a project with more than one host agent must name its target.
func fallbackAgent(agents []repository.EBPFAgent, write bool) (string, error) {
	if len(agents) == 0 {
		// A project without a host agent is an empty state, not a failure:
		// the dashboard keys its "register a host" view on NO_AGENTS.
		return "", errNoHostAgents
	}
	if write && len(agents) > 1 {
		return "", errHostTargetRequired
	}
	return agents[0].ID, nil
}

// jsonWithWarnings answers v and, when the lockout check produced warnings,
// adds them as a top-level "warnings" array ([{code, message}]).
func jsonWithWarnings(c fiber.Ctx, v any, warnings []hostpolicy.FirewallWarning) error {
	if len(warnings) == 0 {
		return c.JSON(v)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var body map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // keep 64-bit values exact through the round trip
	if err := dec.Decode(&body); err != nil {
		return err
	}
	body["warnings"] = warnings
	return c.JSON(body)
}

// resolveAgentAndProject resolves the agent ID and fetches the project ID in
// one shot — required by write handlers that need both for the gRPC push.
// Every write goes through here, so a write names its host when the project
// has more than one (HOST_TARGET_REQUIRED).
func (h *HostPolicyHandler) resolveAgentAndProject(c fiber.Ctx) (agentID, projectID string, err error) {
	agentID, err = h.resolveTargetAgent(c, true)
	if err != nil {
		return
	}
	agent, err := h.Repo.EBPF.GetAgentByID(c.Context(), agentID)
	if err != nil || agent == nil {
		err = errAgentNotFound
		return
	}
	projectID = agent.ProjectID
	return
}

func desiredStateWriteError(c fiber.Ctx, err error) error {
	// Lockout guard: 400 with a stable code the Firewall lockout-check
	// panel keys on, and the guard's own sentence (it names the port or
	// family to fix) as the message.
	if code, ok := hostpolicy.FirewallErrorCode(err); ok {
		return writeClientError(c, code, err, "The firewall change would lock the host out.")
	}
	if errors.Is(err, repository.ErrDesiredStateConflict) {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "desired state changed; reload and retry", "code": "STATE_CONFLICT"})
	}
	slog.Error("desired_state_write_failed", "path", c.Path(), "err", err)
	return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error", "code": "INTERNAL_ERROR"})
}
