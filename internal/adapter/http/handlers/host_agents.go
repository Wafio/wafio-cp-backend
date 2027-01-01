package handlers

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/validate"
)

// RegisterAgent creates a new agent and returns the API key (shown only once).
//
//	POST /api/projects/:id/ebpf/agents  {"name": "production-1"}
func (h *HostPolicyHandler) RegisterAgent(c fiber.Ctx) error {
	userID, _ := c.Locals("user_id").(string)
	var req struct {
		Name string `json:"name"`
	}
	err := c.Bind().Body(&req)
	req.Name = strings.TrimSpace(req.Name)
	if err != nil || req.Name == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "name is required",
			"code":  "VALIDATION_FAILED",
		})
	}
	if len(req.Name) > 255 { // agents.name is VARCHAR(255)
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "name must be at most 255 characters", "code": "VALIDATION_FAILED"})
	}
	if !validate.PlainText(req.Name) {
		return rejectUnsafeName(c, "name")
	}
	projectID, err := h.resolveProjectID(c)
	if err != nil {
		return err
	}

	// Generate a secure random API key (32 bytes = 64 hex chars)
	keyBytes := make([]byte, 32)
	if _, err = rand.Read(keyBytes); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "failed to generate API key",
			"code":  "INTERNAL_ERROR",
		})
	}
	apiKey := hex.EncodeToString(keyBytes)

	// Stored as kind "host" (agents.kind CHECK, migration 000031); this used to
	// insert the pre-000031 "ebpf" and fail on the constraint.
	agent, err := h.Repo.EBPF.RegisterAgentKind(c.Context(), userID, projectID, req.Name, apiKey, "host")
	if err != nil {
		if isUniqueViolation(err) || errors.Is(err, domain.ErrEnrollAgentNameTaken) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error": "An agent with this name already exists in this project.",
				"code":  "CONFLICT",
			})
		}
		slog.Error("host_agent_register_failed", "project_id", projectID, "err", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "failed to register agent",
			"code":  "INTERNAL_ERROR",
		})
	}
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: userID,
		Action: repository.AuditAgentRegistered, TargetType: "agent", TargetID: agent.ID, TargetName: req.Name,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
	})
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"agent":   agent,
		"api_key": apiKey, // shown only once
		"warning": "Save this API key securely. It cannot be retrieved again.",
	})
}

// ListAgents returns the project's host agents, paged with ?limit= (≤ 100;
// omitted = up to 100) and ?offset=. "count" is the number returned (kept for
// existing callers), "total" the full count.
//
//	GET /api/projects/:id/host/agents?limit=&offset=
func (h *HostPolicyHandler) ListAgents(c fiber.Ctx) error {
	projectID, err := h.resolveProjectID(c)
	if err != nil {
		return err
	}
	agents, err := h.Repo.EBPF.ListAgentsByProject(c.Context(), projectID)
	if err != nil {
		slog.Error("host_agents_list_failed", "project_id", projectID, "err", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "internal error",
			"code":  "INTERNAL_ERROR",
		})
	}
	if agents == nil {
		agents = []repository.EBPFAgent{}
	}
	page := parsePage(c, maxListLimit)
	out := pageOf(agents, page)
	return c.JSON(fiber.Map{
		"agents": out,
		"count":  len(out),
		"total":  len(agents),
		"limit":  page.Limit,
		"offset": page.Offset,
	})
}

// DeleteAgent removes an agent of this project and all its data. Same rules
// as DELETE /api/fleet/agents/:agentId (deleteAgentChecked): project member
// or owner, 404 for an agent of another project, 409 AGENT_ONLINE unless
// ?force=1.
//
//	DELETE /api/projects/:id/host/agents/:agentId[?force=1]
func (h *HostPolicyHandler) DeleteAgent(c fiber.Ctx) error {
	return deleteAgentChecked(c, h.Repo, c.Params("id"), c.Params("agentId"), h.GRPCSrv)
}

// addCoverageNotes adds to the agent's coverage_warnings what only the control plane knows: the
// parts of the stored policy this agent does not apply.
func (h *HostPolicyHandler) addCoverageNotes(ctx context.Context, projectID, agentID string, status map[string]json.RawMessage) {
	var notes []string
	var s ebpfDesiredState
	raw, err := h.Repo.EBPF.GetDesiredPortPolicies(ctx, agentID)
	if err == nil && json.Unmarshal(raw, &s) == nil && needsPolicyFeature(&s) {
		for _, note := range leftOutNotes(&s, h.agentFirewallFeatures(ctx, projectID, agentID)) {
			notes = append(notes, note.Message)
		}
	}
	addCoverageWarnings(status, notes...)
}

// statusFields is a status object built by the control plane, in the form the notes are added to.
func statusFields(m fiber.Map) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		setStatusField(out, k, v)
	}
	return out
}

// setStatusField puts v into a status object whose other values stay as the agent sent them.
func setStatusField(status map[string]json.RawMessage, key string, v any) {
	if encoded, err := json.Marshal(v); err == nil {
		status[key] = encoded
	}
}

// addCoverageWarnings appends notes to coverage_warnings and sends the list even when it is empty:
// the dashboard merges status frames, so a note goes away only when a list replaces it.
func addCoverageWarnings(status map[string]json.RawMessage, notes ...string) {
	var reported []string
	_ = json.Unmarshal(status["coverage_warnings"], &reported)
	setStatusField(status, "coverage_warnings", append(append([]string{}, reported...), notes...))
}

// explainUnavailableFirewall adds the agent's down_reason to the delivery it failed for want of
// a firewall.
func explainUnavailableFirewall(states map[string]agentserver.HostBundleApplyStatus, status map[string]json.RawMessage) {
	var reason string
	_ = json.Unmarshal(status["down_reason"], &reason)
	// "firewall unavailable" is the host agent's answer to a push it has no firewall for.
	if st := states["ebpf_state"]; reason != "" && st.Error == "firewall unavailable" {
		st.Error += ": " + reason
		states["ebpf_state"] = st
	}
}

// GetStatus returns the latest eBPF + trace status for an agent.
//
//	GET /api/ebpf/status?agent_id=<uuid>
func (h *HostPolicyHandler) GetStatus(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	requestLiveStatus(h.GRPCSrv, c.Params("id"), agentID)

	// Fetch agent metadata (last_seen, name) so the client can distinguish
	// between "agent registered but never connected", "agent was online but
	// is now stale", and "agent is actively reporting".
	agent, agentErr := h.Repo.EBPF.GetAgentByID(c.Context(), agentID)

	// Consider the agent "online" if any telemetry (not just eBPF status)
	// landed within the last 90 seconds. 90s = 3× the 30s heartbeat interval,
	// giving enough buffer for SSE polling delay and minor clock jitter.
	const agentLivenessWindow = 90 * time.Second
	agentOnline := false
	if agentErr == nil && agent != nil && agent.LastSeen != nil {
		agentOnline = time.Since(*agent.LastSeen) <= agentLivenessWindow
	}

	// Fallback: if the gRPC stream is temporarily broken (reconnecting) but
	// the HTTP host-agent heartbeat is still active, consider the agent online.
	// This prevents a false "Agent Offline" banner during brief gRPC reconnects.
	if !agentOnline {
		if hostLastSeen, err := h.Repo.Host.GetAgentHostLastSeen(c.Context(), agentID); err == nil && hostLastSeen != nil {
			if time.Since(*hostLastSeen) <= agentLivenessWindow {
				agentOnline = true
			}
		}
	}

	payload, _, err := h.Repo.EBPF.LatestStatus(c.Context(), agentID)
	if err != nil {
		if err == pgx.ErrNoRows {
			// No eBPF status row yet. Either the agent was started without
			// --ebpf (in which case it is still online but isn't pushing
			// kernel-firewall status), or it has genuinely never checked in.
			// Surface both facts so the UI can render the right hint.
			resp := fiber.Map{
				"running":        false,
				"never_reported": true,
				"agent_online":   agentOnline,
			}
			if agentErr == nil && agent != nil {
				resp["agent_id"] = agent.ID
				resp["agent_name"] = agent.Name
				if agent.LastSeen != nil {
					resp["agent_last_seen"] = agent.LastSeen
				}
			}
			status := statusFields(resp)
			if agentErr == nil && agent != nil {
				h.addCoverageNotes(c.Context(), agent.ProjectID, agentID, status)
			}
			return c.JSON(status)
		}
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}

	// The agent pushes status wrapped as {"ebpf": {...}}.
	// The frontend expects the inner object directly, but we also inject
	// liveness fields so the UI doesn't have to hit a second endpoint.
	var wrapper map[string]json.RawMessage
	var innerObj map[string]json.RawMessage
	if err := json.Unmarshal(payload, &wrapper); err == nil {
		if inner, ok := wrapper["ebpf"]; ok {
			_ = json.Unmarshal(inner, &innerObj)
		}
	}
	// Never a firewall status: no report yet, or reports with the trace section only.
	neverReported := len(payload) == 0 || wrapper["ebpf"] == nil && wrapper["trace"] != nil
	if innerObj == nil && !neverReported {
		_ = json.Unmarshal(payload, &innerObj)
	}
	if innerObj == nil {
		innerObj = map[string]json.RawMessage{}
	}
	if neverReported {
		setStatusField(innerObj, "running", false)
		setStatusField(innerObj, "never_reported", true)
		setStatusField(innerObj, "agent_id", agentID)
	}
	ingestionJSON, _ := json.Marshal(h.Repo.EBPF.IngestionStatus(agentID))
	innerObj["ingestion"] = ingestionJSON
	agentOnlineJSON, _ := json.Marshal(agentOnline)
	innerObj["agent_online"] = agentOnlineJSON
	if agentErr == nil && agent != nil {
		h.addCoverageNotes(c.Context(), agent.ProjectID, agentID, innerObj)
		if agent.LastSeen != nil {
			lsJSON, _ := json.Marshal(agent.LastSeen)
			innerObj["agent_last_seen"] = lsJSON
		}
		nameJSON, _ := json.Marshal(agent.Name)
		innerObj["agent_name"] = nameJSON
	}
	if reader, ok := h.GRPCSrv.(interface {
		HostBundleStatus(string, string) map[string]agentserver.HostBundleApplyStatus
	}); ok && agent != nil {
		states := reader.HostBundleStatus(agentID, agent.ProjectID)
		explainUnavailableFirewall(states, innerObj)
		bundleJSON, _ := json.Marshal(states)
		innerObj["bundle_status"] = bundleJSON
	}
	out, _ := json.Marshal(innerObj)
	c.Set("Content-Type", "application/json")
	return c.Send(out)
}

// GetMetrics returns the latest aggregated metrics for an agent.
//
//	GET /api/ebpf/metrics?agent_id=<uuid>
func (h *HostPolicyHandler) GetMetrics(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	requestLiveStatus(h.GRPCSrv, c.Params("id"), agentID)
	m, err := h.Repo.EBPF.LatestMetrics(c.Context(), agentID)
	if err != nil {
		if err == pgx.ErrNoRows {
			// Return JSON null (not {}) so the frontend can reliably detect "no metrics yet"
			// via a single falsy check. An empty object is truthy and causes the UI to
			// attempt to render hero cards with undefined numeric fields.
			c.Set("Content-Type", "application/json")
			return c.Send([]byte("null"))
		}
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	return c.JSON(m)
}

// GetEvents returns recent firewall events for an agent. ?limit= defaults to
// 100 and is capped at 1000.
//
//	GET /api/projects/:id/host/events?agent_id=<uuid>&limit=100
func (h *HostPolicyHandler) GetEvents(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 100)
	events, err := h.Repo.EBPF.RecentEvents(c.Context(), agentID, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if events == nil {
		events = []repository.EBPFEventRow{}
	}
	return c.JSON(fiber.Map{
		"events": events,
		"count":  len(events),
	})
}

// LiveTelemetryRequester asks a connected host agent of a project to send
// its connections and bandwidth snapshots live (RequestLiveTelemetry), or
// its status, trace stats, rule hit counts and metrics live
// (RequestLiveStatus); agentserver.Server.
type LiveTelemetryRequester interface {
	RequestLiveTelemetry(projectID, agentID string)
	RequestLiveStatus(projectID, agentID string)
}

// requestLiveTelemetry asks for live snapshots of agentID when srv can (a
// nil *agentserver.Server is a no-op there).
func requestLiveTelemetry(srv GRPCPolicyPusher, projectID, agentID string) {
	if r, ok := srv.(LiveTelemetryRequester); ok {
		r.RequestLiveTelemetry(projectID, agentID)
	}
}

// requestLiveStatus asks for live status and metrics of agentID when srv
// can (a nil *agentserver.Server is a no-op there).
func requestLiveStatus(srv GRPCPolicyPusher, projectID, agentID string) {
	if r, ok := srv.(LiveTelemetryRequester); ok {
		r.RequestLiveStatus(projectID, agentID)
	}
}

// ListConnections returns the latest conntrack snapshot for an agent.
// ?limit= defaults to 100 and is capped at 1000.
//
//	GET /api/projects/:id/host/connections?agent_id=<uuid>&limit=100
func (h *HostPolicyHandler) ListConnections(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 100)
	requestLiveTelemetry(h.GRPCSrv, c.Params("id"), agentID)
	conns, err := h.Repo.EBPF.ListConnections(c.Context(), agentID, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if conns == nil {
		conns = []repository.EBPFConnectionRow{}
	}
	return c.JSON(fiber.Map{
		"connections": conns,
		"count":       len(conns),
	})
}

// ListBandwidth returns the latest bandwidth snapshot for an agent.
// ?limit= defaults to 100 and is capped at 1000.
//
//	GET /api/projects/:id/host/bandwidth?agent_id=<uuid>&limit=100
func (h *HostPolicyHandler) ListBandwidth(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 100)
	requestLiveTelemetry(h.GRPCSrv, c.Params("id"), agentID)
	entries, err := h.Repo.EBPF.ListBandwidth(c.Context(), agentID, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if entries == nil {
		entries = []repository.EBPFBandwidthRow{}
	}
	return c.JSON(fiber.Map{
		"entries": entries,
		"count":   len(entries),
	})
}
