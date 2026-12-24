package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// GetTraceStatus returns the latest trace status from status snapshot.
//
//	GET /api/ebpf/trace/status
func (h *HostPolicyHandler) GetTraceStatus(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	requestLiveStatus(h.GRPCSrv, c.Params("id"), agentID)

	// Compute agent liveness (same window as GetStatus).
	const agentLivenessWindow = 90 * time.Second
	agentOnline := false
	agent, agentErr := h.Repo.EBPF.GetAgentByID(c.Context(), agentID)
	if agentErr == nil && agent != nil && agent.LastSeen != nil {
		agentOnline = time.Since(*agent.LastSeen) <= agentLivenessWindow
	}
	if !agentOnline {
		if hostLastSeen, err := h.Repo.Host.GetAgentHostLastSeen(c.Context(), agentID); err == nil && hostLastSeen != nil {
			if time.Since(*hostLastSeen) <= agentLivenessWindow {
				agentOnline = true
			}
		}
	}

	// Every answer, with or without a status from the agent, carries what the control plane knows
	// about full coverage and Kill blocking.
	answer := func(status map[string]json.RawMessage) error {
		if agentErr == nil && agent != nil {
			h.addEnforcementCoverage(c.Context(), agent.ProjectID, agentID, status)
			h.addKillBlocking(c.Context(), agent.ProjectID, agentID, status)
		}
		return c.JSON(status)
	}

	payload, _, err := h.Repo.EBPF.LatestStatus(c.Context(), agentID)
	if err != nil || len(payload) == 0 {
		resp := fiber.Map{"running": false, "agent_online": agentOnline, "never_reported": true}
		if agentErr == nil && agent != nil {
			resp["agent_id"] = agent.ID
			resp["agent_name"] = agent.Name
			if agent.LastSeen != nil {
				resp["agent_last_seen"] = agent.LastSeen
			}
		}
		return answer(statusFields(resp))
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(payload, &m); err != nil {
		return answer(statusFields(fiber.Map{"running": false, "agent_online": agentOnline}))
	}
	if traceRaw, ok := m["trace"]; ok {
		// Inject agent_online so the UI can render liveness without a separate call.
		var traceMap map[string]json.RawMessage
		if json.Unmarshal(traceRaw, &traceMap) == nil && traceMap != nil {
			setStatusField(traceMap, "agent_online", agentOnline)
			if reader, ok := h.GRPCSrv.(interface {
				HostBundleStatus(string, string) map[string]agentserver.HostBundleApplyStatus
			}); ok && agent != nil {
				setStatusField(traceMap, "bundle_status", reader.HostBundleStatus(agentID, agent.ProjectID))
				setStatusField(traceMap, "ingestion", h.Repo.EBPF.IngestionStatus(agentID))
			}
			if agentErr == nil && agent != nil && agent.LastSeen != nil {
				setStatusField(traceMap, "agent_last_seen", agent.LastSeen)
			}
			return answer(traceMap)
		}
	}
	return answer(statusFields(fiber.Map{"running": false, "agent_online": agentOnline}))
}

// addEnforcementCoverage sets enforcement_coverage_supported, null while no connected agent can
// say, so that only a control plane without the field leaves it out. It notes a stored full policy
// the agent applies as standard.
func (h *HostPolicyHandler) addEnforcementCoverage(ctx context.Context, projectID, agentID string, status map[string]json.RawMessage) {
	var supported *bool
	var notes []string
	if applies, connected := h.hostFeature(projectID, agentID, hostpolicy.EnforcementCoverageFeature); connected {
		supported = &applies
		if !applies {
			rows, err := h.Repo.EBPF.ListTracePoliciesByAgent(ctx, agentID)
			if err == nil && slices.ContainsFunc(rows, func(r repository.TracePolicyRow) bool {
				return r.Enabled && r.EnforcementCoverage == hostpolicy.EnforcementCoverageFull
			}) {
				notes = append(notes, enforcementCoverageUnsupported.Message)
			}
		}
	}
	setStatusField(status, "enforcement_coverage_supported", supported)
	addCoverageWarnings(status, notes...)
}

// addKillBlocking sets kill_blocking, null while nobody chose, and why it cannot be turned on.
// status is the trace section of a status answer.
func (h *HostPolicyHandler) addKillBlocking(ctx context.Context, projectID, agentID string, status map[string]json.RawMessage) {
	on, err := h.Repo.EBPF.KillBlocking(ctx, agentID)
	if err != nil {
		return // no answer is not "nobody chose"
	}
	setStatusField(status, "kill_blocking", on)
	setStatusField(status, "kill_blocking_unavailable", h.killBlockingUnavailable(projectID, agentID, status))
}

// killBlockingUnavailable is why Kill blocking cannot be turned on for a host, "" when it can:
// the first reason that holds. status is the trace section of the host's latest status, nil or
// without "running" when tracing is stopped.
func (h *HostPolicyHandler) killBlockingUnavailable(projectID, agentID string, status map[string]json.RawMessage) string {
	supported, connected := h.hostFeature(projectID, agentID, hostpolicy.KillBlockingFeature)
	var running, hostOff bool
	var lsmState string
	_ = json.Unmarshal(status["running"], &running)
	_ = json.Unmarshal(status["lsm_state"], &lsmState)
	_ = json.Unmarshal(status["lsm_host_off"], &hostOff)
	switch {
	case !connected:
		return "not_connected"
	case !supported:
		return "agent_too_old"
	case !running:
		return "tracing_stopped"
	case lsmState == "kernel_unsupported", lsmState == "kernel_lacks_bpf":
		return lsmState
	case hostOff:
		return "host_off"
	}
	return ""
}

// killBlockingRefusals is the sentence for each reason, as the dashboard shows it.
var killBlockingRefusals = map[string]string{
	"agent_too_old":      "This host's agent is too old to be switched from here.",
	"tracing_stopped":    "Not available while runtime tracing is stopped.",
	"kernel_unsupported": "Not available: this server's kernel has no BPF-LSM.",
	"kernel_lacks_bpf":   "Not available yet: this server did not start with BPF-LSM.",
	"host_off":           "Turned off on the server: it cannot be turned on from here.",
}

// killBlockingRefusal is why Kill blocking cannot be turned on now, with the sentence the dashboard
// shows for it; both "" when it can.
func (h *HostPolicyHandler) killBlockingRefusal(ctx context.Context, projectID, agentID string) (reason, message string, err error) {
	payload, _, err := h.Repo.EBPF.LatestStatus(ctx, agentID)
	if err != nil {
		return "", "", err
	}
	var latest struct {
		Trace map[string]json.RawMessage `json:"trace"`
	}
	_ = json.Unmarshal(payload, &latest) // a status that does not parse reports no tracing
	reason = h.killBlockingUnavailable(projectID, agentID, latest.Trace)
	if reason != "not_connected" {
		return reason, killBlockingRefusals[reason], nil
	}
	agent, err := h.Repo.EBPF.GetAgentByID(ctx, agentID)
	if err != nil {
		return "", "", err
	}
	if len(payload) == 0 || agent.LastSeen == nil {
		return reason, "Not connected. The agent has not reported yet.", nil
	}
	chosen, err := h.Repo.EBPF.KillBlocking(ctx, agentID)
	if err != nil {
		return "", "", err
	}
	var lsmState string
	_ = json.Unmarshal(latest.Trace["lsm_state"], &lsmState)
	state := "off"
	// Chosen, or what the host said last while nobody chose.
	if chosen != nil && *chosen || chosen == nil && slices.Contains([]string{"active", "unverified", "failed", "missing_object"}, lsmState) {
		state = "on"
	}
	return reason, "Not connected. Last known state: " + state + ", seen " + ago(*agent.LastSeen) + ".", nil
}

// ago words the time since t: "5 minutes ago".
func ago(t time.Time) string {
	n, unit := int(time.Since(t).Minutes()), "minute"
	switch {
	case n < 1:
		return "less than a minute ago"
	case n >= 48*60:
		n, unit = n/(24*60), "day"
	case n >= 60:
		n, unit = n/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return strconv.Itoa(n) + " " + unit + " ago"
}

// GetTraceEvents returns recent trace events. ?limit= defaults to 500 and is
// capped at 1000.
//
//	GET /api/projects/:id/host/trace/events?agent_id=<uuid>&limit=500
func (h *HostPolicyHandler) GetTraceEvents(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 500)
	sinceMinutes, _ := strconv.Atoi(c.Query("since_minutes", "0"))
	minSeverityStr := strings.ToLower(c.Query("min_severity", ""))
	minSeverity := severityNameToInt(minSeverityStr)

	var events []repository.TraceEventRow
	if sinceMinutes > 0 {
		since := time.Now().Add(-time.Duration(sinceMinutes) * time.Minute)
		// Pass minSeverity so DB filters in-DB rather than over-fetching.
		events, err = h.Repo.EBPF.RecentTraceEventsSince(c.Context(), agentID, since, limit, minSeverity)
	} else {
		// No time window: fetch more rows so in-memory severity filter has candidates.
		fetchLimit := limit
		if minSeverity > 0 {
			fetchLimit = limit * 10
			if fetchLimit > 5000 {
				fetchLimit = 5000
			}
		}
		events, err = h.Repo.EBPF.RecentTraceEvents(c.Context(), agentID, fetchLimit)
	}
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if events == nil {
		events = []repository.TraceEventRow{}
	}

	// For non-sinceMinutes path only: apply in-memory severity filter and cap.
	if sinceMinutes == 0 && minSeverity > 0 {
		filtered := events[:0]
		for _, e := range events {
			if e.Severity >= minSeverity {
				filtered = append(filtered, e)
				if len(filtered) >= limit {
					break
				}
			}
		}
		events = filtered
	} else if len(events) > limit {
		events = events[:limit]
	}

	return c.JSON(events)
}

// GetTraceEventsByCategory returns trace events filtered by category.
// ?limit= defaults to 500 and is capped at 1000.
//
//	GET /api/projects/:id/host/trace/events/:category?agent_id=<uuid>&limit=500
func (h *HostPolicyHandler) GetTraceEventsByCategory(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	category := c.Params("category")
	limit := boundedLimit(c, 500)
	events, err := h.Repo.EBPF.RecentTraceEventsByCategory(c.Context(), agentID, category, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if events == nil {
		events = []repository.TraceEventRow{}
	}
	return c.JSON(events)
}

// GetTraceStats returns latest trace stats.
//
//	GET /api/ebpf/trace/stats?agent_id=<uuid>
func (h *HostPolicyHandler) GetTraceStats(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	requestLiveStatus(h.GRPCSrv, c.Params("id"), agentID)
	payload, _, err := h.Repo.EBPF.LatestTraceStats(c.Context(), agentID)
	if err != nil {
		return c.JSON(fiber.Map{})
	}
	return sendStoredJSONObject(c, payload)
}

// sendStoredJSONObject answers a JSON object an agent reported and the
// control plane stored as is. An agent that never reported has no row value
// (NULL, a nil payload without an error), which used to go out as an empty
// body with a JSON content type; it and a stored JSON null answer {}.
func sendStoredJSONObject(c fiber.Ctx, payload []byte) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return c.JSON(fiber.Map{})
	}
	c.Set("Content-Type", "application/json")
	return c.Send(payload)
}

// GetTraceConfig returns the trace config from the desired state.
// Falls back to sensible defaults if never configured.
//
//	GET /api/ebpf/trace/config
func (h *HostPolicyHandler) GetTraceConfig(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if s.TraceConfig != nil {
		return c.JSON(s.TraceConfig)
	}
	return c.JSON(fiber.Map{
		"enabled":      true,
		"filter_self":  true,
		"min_severity": "info",
		"event_types":  []string{},
	})
}

// PutKillBlocking stores whether the Kill policies and kill chains of a host also block in the
// kernel, and sends the choice with the trace policies. "Off" is always stored, also for a host
// that is away. "On" needs the owner role and a host that can do it.
//
//	PUT /api/projects/:id/host/trace/kill-blocking?agent_id=<uuid>
func (h *HostPolicyHandler) PutKillBlocking(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var body struct {
		KillBlocking *bool `json:"kill_blocking"`
	}
	if err := json.Unmarshal(c.Body(), &body); err != nil || body.KillBlocking == nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "kill_blocking must be true or false", "code": "BAD_REQUEST"})
	}
	on := *body.KillBlocking
	if on {
		if !isProjectOwner(c) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "Only a project owner can turn this on. A member can turn it off.", "code": "FORBIDDEN"})
		}
		reason, message, err := h.killBlockingRefusal(c.Context(), projectID, agentID)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
		}
		if reason != "" {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": message, "code": "KILL_BLOCKING_UNAVAILABLE", "reason": reason})
		}
	}
	old, err := h.Repo.EBPF.SetKillBlocking(c.Context(), projectID, agentID, on)
	if errors.Is(err, pgx.ErrNoRows) {
		return errAgentNotFound // deleted since it was resolved
	}
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	// Pushed also when nothing changed: saving again is how an operator retries.
	h.pushPoliciesAfterChange(agentID, projectID)
	if old == nil || *old != on {
		userID, _ := c.Locals("user_id").(string)
		_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
			ProjectID: projectID, ActorUserID: userID,
			Action: repository.AuditTraceKillBlocking, TargetType: "agent", TargetID: agentID,
			IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
			MetadataJSON: map[string]any{"old": old, "new": on},
		})
	}
	return c.JSON(fiber.Map{"kill_blocking": on})
}

// PutTraceConfig updates the trace config in the desired state and pushes to agent.
//
//	PUT /api/ebpf/trace/config
func (h *HostPolicyHandler) PutTraceConfig(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}
	var cfg hostpolicy.TraceConfigAPI
	if err := json.Unmarshal(c.Body(), &cfg); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid trace config body", "code": "BAD_REQUEST"})
	}
	s, stateErr := h.readState(c.Context(), agentID)
	if stateErr != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "desired state unavailable", "code": "STATE_UNAVAILABLE"})
	}
	if err := hostpolicy.ValidateTraceConfig(cfg); err != nil {
		return invalidInput(c, "BAD_REQUEST", err)
	}
	s.TraceConfig = &cfg
	if _, err := h.writeState(c.Context(), agentID, projectID, s); err != nil {
		return desiredStateWriteError(c, err)
	}
	tcUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: tcUserID,
		Action: repository.AuditTraceConfigUpdated, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"config": cfg},
	})
	return c.JSON(cfg)
}

// GetEnforcementLog returns recent enforcement log entries. ?limit= defaults
// to 500 and is capped at 1000.
//
//	GET /api/projects/:id/host/trace/enforcement?agent_id=<uuid>&limit=500
func (h *HostPolicyHandler) GetEnforcementLog(c fiber.Ctx) error {
	agentID, err := h.resolveAgentID(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 500)
	sinceMinutes, _ := strconv.Atoi(c.Query("since_minutes", "0"))

	var entries []repository.EnforcementLogRow
	if sinceMinutes > 0 {
		since := time.Now().Add(-time.Duration(sinceMinutes) * time.Minute)
		entries, err = h.Repo.EBPF.RecentEnforcementLogSince(c.Context(), agentID, since, limit)
	} else {
		entries, err = h.Repo.EBPF.RecentEnforcementLog(c.Context(), agentID, limit)
	}
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if entries == nil {
		entries = []repository.EnforcementLogRow{}
	}
	return c.JSON(entries)
}

// GetTraceTypes returns the static list of all trace event types.
//
//	GET /api/ebpf/trace/types
func (h *HostPolicyHandler) GetTraceTypes(c fiber.Ctx) error {
	type eventTypeInfo struct {
		ID          uint32 `json:"id"`
		Name        string `json:"name"`
		Category    string `json:"category"`
		Description string `json:"description"`
	}
	var types []eventTypeInfo
	for id := uint32(1); id <= hostpolicy.TraceEventMax; id++ {
		info := hostpolicy.TraceEventTypes[id]
		var catParts []string
		if info.Category&hostpolicy.CatProcess != 0 {
			catParts = append(catParts, "process")
		}
		if info.Category&hostpolicy.CatFile != 0 {
			catParts = append(catParts, "file")
		}
		if info.Category&hostpolicy.CatNetwork != 0 {
			catParts = append(catParts, "network")
		}
		if info.Category&hostpolicy.CatSecurity != 0 {
			catParts = append(catParts, "security")
		}
		if info.Category&hostpolicy.CatContainer != 0 {
			catParts = append(catParts, "container")
		}
		cat := "unknown"
		if len(catParts) > 0 {
			cat = catParts[0]
			for i := 1; i < len(catParts); i++ {
				cat += "," + catParts[i]
			}
		}
		types = append(types, eventTypeInfo{
			ID:          id,
			Name:        info.Name,
			Category:    cat,
			Description: info.Description,
		})
	}
	return c.JSON(types)
}

// ClearEnforcementLog deletes all stored enforcement log entries of the
// agent.
//
// Only the stored rows are cleared: agents have no HTTP callback (migration
// 000031), so an agent may still send entries it buffered before the clear;
// cleared_at lets the dashboard hide those.
//
//	DELETE /api/ebpf/trace/enforcement-log
func (h *HostPolicyHandler) ClearEnforcementLog(c fiber.Ctx) error {
	agentID, projectID, err := h.resolveAgentAndProject(c)
	if err != nil {
		return err
	}

	// Take the clear time before deleting, so the dashboard can hide
	// entries that arrive late.
	clearedAt := time.Now().UTC()

	// Delete + VACUUM the DB rows.
	if err := h.Repo.EBPF.ClearEnforcementLog(c.Context(), agentID); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	clearUserID, _ := c.Locals("user_id").(string)
	_ = h.Repo.Audit.Log(c.Context(), repository.AuditEvent{
		ProjectID: projectID, ActorUserID: clearUserID,
		Action: repository.AuditFirewallLogCleared, TargetType: "agent", TargetID: agentID,
		IP: c.IP(), UserAgent: string(c.Request().Header.UserAgent()),
		MetadataJSON: map[string]any{"cleared_at": clearedAt.Format(time.RFC3339)},
	})
	return c.JSON(fiber.Map{"status": "cleared", "cleared_at": clearedAt.Format(time.RFC3339Nano)})
}
