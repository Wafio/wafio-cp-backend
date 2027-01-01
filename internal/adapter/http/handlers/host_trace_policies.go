package handlers

import (
	"cmp"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// The agent owns the live PolicyEngine in memory; the server is the source of truth in
// ebpf_trace_policies and pushes every change to the agent over gRPC (pushPoliciesAfterChange).
// These handlers read and write only the stored rows: agents have had no HTTP callback since
// migration 000031 dropped agents.callback_url.

// ListPolicies returns the stored policies of the agent.
//
//	GET /api/ebpf/trace/policies
func (h *HostPolicyHandler) ListPolicies(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}

	// The stored copies; agents get changes over gRPC (pushPoliciesAfterChange)
	// and report hit counts with their telemetry.
	rows, err := h.Repo.EBPF.ListTracePoliciesByAgent(c.Context(), agentID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	out := make([]hostpolicy.EnforcementPolicy, 0, len(rows))
	for i := range rows {
		out = append(out, *rowToPolicy(&rows[i]))
	}
	return c.JSON(out)
}

// errBlockAction answers a policy that names the removed block action. Events
// and enforcement log rows recorded with it are still read.
var errBlockAction = errors.New("trace policies no longer have a block action: to block outbound traffic to an address, add it to the firewall egress blocklist (Destination addresses to block); to stop a process, use the kill action")

func refuseBlockAction(p hostpolicy.EnforcementPolicy) error {
	if hostpolicy.ParseActionName(p.Action) == hostpolicy.ActionBlock {
		return errBlockAction
	}
	return nil
}

func refuseCoverage(p hostpolicy.EnforcementPolicy) error {
	if !hostpolicy.ValidEnforcementCoverage(p.EnforcementCoverage) {
		return errors.New("enforcement_coverage must be standard or full")
	}
	return nil
}

// enforcementCoverageUnsupported is the coverage note for a full policy on a host whose agent
// applies it as standard.
var enforcementCoverageUnsupported = hostpolicy.FirewallWarning{
	Code: "ENFORCEMENT_COVERAGE_UNSUPPORTED",
	Message: "This agent does not support full coverage: it applies standard coverage to these policies " +
		"until it is updated.",
}

// hostFeature reports whether a connected stream of the host agent listed feature in Hello;
// connected is false when the agent has no stream, so nothing is known.
func (h *HostPolicyHandler) hostFeature(projectID, agentID, feature string) (supported, connected bool) {
	if reader, ok := h.GRPCSrv.(interface {
		HostAgentFeature(string, string, string) (bool, bool)
	}); ok {
		return reader.HostAgentFeature(agentID, projectID, feature)
	}
	return false, false
}

// coverageWarnings is the note for a saved policy of the given coverage.
func (h *HostPolicyHandler) coverageWarnings(projectID, agentID, coverage string) []hostpolicy.FirewallWarning {
	if coverage != hostpolicy.EnforcementCoverageFull {
		return nil
	}
	if supported, connected := h.hostFeature(projectID, agentID, hostpolicy.EnforcementCoverageFeature); supported || !connected {
		return nil
	}
	return []hostpolicy.FirewallWarning{enforcementCoverageUnsupported}
}

// CreatePolicy stores a new policy (201 with the stored policy) and pushes
// the agent's policies over gRPC.
//
//	POST /api/ebpf/trace/policies
func (h *HostPolicyHandler) CreatePolicy(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var requestedPolicy hostpolicy.EnforcementPolicy
	if err := json.Unmarshal(c.Body(), &requestedPolicy); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid policy body", "code": "BAD_REQUEST"})
	}
	if err := cmp.Or(errLargeRule(requestedPolicy, nil), hostpolicy.ValidateEnforcementPolicy(requestedPolicy)); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	if err := refuseBlockAction(requestedPolicy); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	if err := refuseCoverage(requestedPolicy); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	createPolicyUserID, _ := c.Locals("user_id").(string)
	pol := requestedPolicy
	// Normalise kernel enforcement flags: when user asks for kernel enforcement,
	// set both KernelEnforce and KernelEnforceRequested so the agent receives
	// the correct intent and can apply kernel-side rules.
	if pol.KernelEnforce {
		pol.KernelEnforceRequested = true
	}
	// A new policy compares process names as whole words unless the request
	// chose a mode.
	hostpolicy.DefaultCommMatchMode(&pol, "")
	// Assign a synthetic policy_id (max existing + 1 for this agent),
	// allocated and inserted atomically: a concurrent create never gets the
	// same id or overwrites another policy (migration 000101).
	pol.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	pol.UpdatedAt = pol.CreatedAt
	_, nextID, perr := h.Repo.EBPF.CreateTracePolicy(c.Context(), policyToRow(agentID, &pol))
	if perr != nil {
		log.Printf("[trace policy] create failed agent=%s: %v", agentID, perr)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save policy"})
	}
	pol.ID = clampUint32(nextID)
	log.Printf("[trace policy] policy %q saved (id=%d)", pol.Name, pol.ID)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: createPolicyUserID,
		Action: repository.AuditTracePolicyCreated, TargetType: "trace_policy", TargetID: agentID, TargetName: pol.Name,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"policy_id": pol.ID, "policy_name": pol.Name, "enabled": pol.Enabled, "kernel_enforce": pol.KernelEnforce,
			"enforcement_coverage": cmp.Or(pol.EnforcementCoverage, hostpolicy.EnforcementCoverageStandard)},
	})
	h.pushPoliciesAfterChange(agentID, projectID)
	if pol.EnforcementCoverage == hostpolicy.EnforcementCoverageStandard {
		pol.EnforcementCoverage = ""
	}
	return jsonWithWarnings(c.Status(http.StatusCreated), pol, h.coverageWarnings(projectID, agentID, pol.EnforcementCoverage))
}

// GetPolicy returns one stored policy.
//
//	GET /api/ebpf/trace/policies/:id
func (h *HostPolicyHandler) GetPolicy(c fiber.Ctx) error {
	policyID := c.Params("policyId")
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	pid, ok := parsePolicyID(policyID)
	if !ok {
		return invalidPolicyID(c)
	}
	rows, rerr := h.Repo.EBPF.ListTracePoliciesByAgent(c.Context(), agentID)
	if rerr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	for i := range rows {
		if rows[i].PolicyID != nil && *rows[i].PolicyID == pid {
			return c.JSON(rowToPolicy(&rows[i]))
		}
	}
	return policyNotFound(c)
}

// UpdatePolicy updates a stored policy, answers the stored row and pushes
// the agent's policies over gRPC.
//
//	PUT /api/projects/:id/ebpf/trace/policies/:policyId
func (h *HostPolicyHandler) UpdatePolicy(c fiber.Ctx) error {
	policyID := c.Params("policyId")
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	pid, ok := parsePolicyID(policyID)
	if !ok {
		return invalidPolicyID(c)
	}
	var requestedPolicy hostpolicy.EnforcementPolicy
	if err := json.Unmarshal(c.Body(), &requestedPolicy); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid policy body", "code": "BAD_REQUEST"})
	}
	if err := hostpolicy.ValidateEnforcementPolicy(requestedPolicy); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	if err := refuseBlockAction(requestedPolicy); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	if err := refuseCoverage(requestedPolicy); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	updatePolicyUserID, _ := c.Locals("user_id").(string)
	pol := requestedPolicy
	// The upsert below inserts when no row matches, so an update of a
	// policy the agent never had must stop here rather than create it.
	rows, lerr := h.Repo.EBPF.ListTracePoliciesByAgent(c.Context(), agentID)
	if lerr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to update policy"})
	}
	existing := findStoredPolicy(rows, pid)
	if existing == nil {
		return policyNotFound(c)
	}
	if err := errLargeRule(requestedPolicy, rowToPolicy(existing)); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	pol.ID = clampUint32(pid)
	pol.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	// An update without match_comm_mode keeps the stored mode: a
	// client that predates the field must not silently re-scope the policy.
	if pol.MatchCommMode == "" {
		hostpolicy.DefaultCommMatchMode(&pol, existingCommMatchMode(rows, pid))
	}
	row := policyToRow(agentID, &pol)
	if _, perr := h.Repo.EBPF.UpsertTracePolicy(c.Context(), row); perr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to update policy"})
	}
	log.Printf("[trace policy] policy %d updated", pid)
	// Answer the stored row, as GetPolicy does: the request body has no
	// created_at, hit count or the fields the upsert keeps.
	if stored, serr := h.Repo.EBPF.ListTracePoliciesByAgent(c.Context(), agentID); serr == nil {
		if row := findStoredPolicy(stored, pid); row != nil {
			pol = *rowToPolicy(row)
		}
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: updatePolicyUserID,
		Action: repository.AuditTracePolicyUpdated, TargetType: "trace_policy", TargetID: agentID, TargetName: pol.Name,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"policy_id": pol.ID, "policy_name": pol.Name, "enabled": pol.Enabled,
			"enforcement_coverage": cmp.Or(pol.EnforcementCoverage, hostpolicy.EnforcementCoverageStandard)},
	})
	h.pushPoliciesAfterChange(agentID, projectID)
	return jsonWithWarnings(c, pol, h.coverageWarnings(projectID, agentID, pol.EnforcementCoverage))
}

// DeletePolicy removes a stored policy and pushes the agent's policies over
// gRPC.
//
//	DELETE /api/projects/:id/ebpf/trace/policies/:policyId
func (h *HostPolicyHandler) DeletePolicy(c fiber.Ctx) error {
	policyID := c.Params("policyId")
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	pid, ok := parsePolicyID(policyID)
	if !ok {
		return invalidPolicyID(c)
	}
	deletePolicyUserID, _ := c.Locals("user_id").(string)
	rows, lerr := h.Repo.EBPF.ListTracePoliciesByAgent(c.Context(), agentID)
	if lerr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to delete policy"})
	}
	if !hasStoredPolicy(rows, pid) {
		return policyNotFound(c)
	}
	if derr := h.Repo.EBPF.DeleteTracePolicyByPolicyID(c.Context(), agentID, pid); derr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to delete policy"})
	}
	log.Printf("[trace policy] policy %d deleted", pid)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: deletePolicyUserID,
		Action: repository.AuditTracePolicyDeleted, TargetType: "trace_policy", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"policy_id": pid},
	})
	h.pushPoliciesAfterChange(agentID, projectID)
	return c.JSON(fiber.Map{"status": "deleted", "policy_id": pid})
}

// policyToRow converts the agent-facing struct into a TracePolicyRow ready
// for the persistence layer.
func policyToRow(agentID string, p *hostpolicy.EnforcementPolicy) *repository.TracePolicyRow {
	pid := int(p.ID)
	row := &repository.TracePolicyRow{
		AgentID: agentID, PolicyID: &pid,
		Name: p.Name, Description: p.Description, Enabled: p.Enabled,
		EventTypes: p.EventTypes, MinSeverity: p.MinSeverity,
		MatchComm: p.MatchComm, MatchCommMode: p.MatchCommMode, MatchFilename: p.MatchFilename,
		MatchUID: p.MatchUID, MatchDestPort: p.MatchDestPort, MatchDestIP: p.MatchDestIP,
		Action: p.Action, KillAcknowledged: p.KillAcknowledged, EnforcementCoverage: p.EnforcementCoverage,
		KernelEnforce: p.KernelEnforce, KernelEnforceRequested: p.KernelEnforceRequested,
		AutoDowngraded: p.AutoDowngraded, EnforcementMode: p.EnforcementMode,
		MITRETechniqueID: p.MITRETechniqueID, MITRETechniqueName: p.MITRETechniqueName,
		MITRETactic: p.MITRETactic, Severity: p.Severity, Tags: p.Tags,
		HitCount: clampInt64FromUint64(p.HitCount),
	}
	return row
}

// hasStoredPolicy reports whether policy pid is among an agent's persisted rows.
func hasStoredPolicy(rows []repository.TracePolicyRow, pid int) bool {
	return findStoredPolicy(rows, pid) != nil
}

// findStoredPolicy is policy pid among an agent's persisted rows, or nil.
func findStoredPolicy(rows []repository.TracePolicyRow, pid int) *repository.TracePolicyRow {
	for i := range rows {
		if rows[i].PolicyID != nil && *rows[i].PolicyID == pid {
			return &rows[i]
		}
	}
	return nil
}

// parsePolicyID reads a trace policy id from the path: a positive decimal
// integer that fits the agent's uint32 ids.
func parsePolicyID(s string) (int, bool) {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return 0, false
	}
	return int(n), true
}

func invalidPolicyID(c fiber.Ctx) error {
	return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid policy id", "code": "INVALID_POLICY_ID"})
}

func policyNotFound(c fiber.Ctx) error {
	return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "policy not found", "code": "NOT_FOUND"})
}

// existingCommMatchMode is the stored match_comm_mode of policy pid among an
// agent's persisted rows, or "" when the row is not there.
func existingCommMatchMode(rows []repository.TracePolicyRow, pid int) string {
	for i := range rows {
		if rows[i].PolicyID != nil && *rows[i].PolicyID == pid {
			return rows[i].MatchCommMode
		}
	}
	return ""
}

// rowToPolicy reverses policyToRow for serving cached state to the dashboard.
func rowToPolicy(row *repository.TracePolicyRow) *hostpolicy.EnforcementPolicy {
	p := &hostpolicy.EnforcementPolicy{
		Name: row.Name, Description: row.Description, Enabled: row.Enabled,
		EventTypes: row.EventTypes, MinSeverity: row.MinSeverity,
		MatchComm: row.MatchComm, MatchCommMode: row.MatchCommMode, MatchFilename: row.MatchFilename,
		MatchUID: row.MatchUID, MatchDestPort: row.MatchDestPort, MatchDestIP: row.MatchDestIP,
		Action: row.Action, KillAcknowledged: row.KillAcknowledged,
		KernelEnforce: row.KernelEnforce, KernelEnforceRequested: row.KernelEnforceRequested,
		AutoDowngraded: row.AutoDowngraded, EnforcementMode: row.EnforcementMode,
		MITRETechniqueID: row.MITRETechniqueID, MITRETechniqueName: row.MITRETechniqueName,
		MITRETactic: row.MITRETactic, Severity: row.Severity, Tags: row.Tags,
		HitCount:  clampUint64FromInt64(row.HitCount),
		CreatedAt: row.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt: row.UpdatedAt.UTC().Format(time.RFC3339),
	}
	// Standard is left out, so a policy stored before the choice reads as it did.
	if row.EnforcementCoverage == hostpolicy.EnforcementCoverageFull {
		p.EnforcementCoverage = row.EnforcementCoverage
	}
	if row.PolicyID != nil {
		p.ID = clampUint32(*row.PolicyID)
	}
	return p
}
