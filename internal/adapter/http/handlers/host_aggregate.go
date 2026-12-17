package handlers

import (
	"encoding/json"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

// resolveProjectAgentList returns non-WAF agents for the project, optionally
// narrowed to a single agent (?agent_id=) or a specific host (?host_id=).
//
// Priority: agent_id > host_id > all project agents.
// agent_id is used when agents are registered via gRPC mTLS (host_id is NULL).
// host_id  is used when agents are registered via Host Key (host_id is set).
func (h *HostPolicyHandler) resolveProjectAgentList(c fiber.Ctx) ([]repository.EBPFAgent, error) {
	projectID, err := h.resolveProjectID(c)
	if err != nil {
		return nil, err
	}

	if agentID := c.Query("agent_id"); agentID != "" {
		agent, err := h.Repo.EBPF.GetAgentByID(c.Context(), agentID)
		if err != nil || agent == nil || agent.ProjectID != projectID {
			return []repository.EBPFAgent{}, nil
		}
		return []repository.EBPFAgent{*agent}, nil
	}

	if hostID := c.Query("host_id"); hostID != "" {
		// Scoped in SQL rather than filtered afterwards: the predicate belongs
		// next to the query so a later edit cannot drop it and still look right.
		agents, err := h.Repo.EBPF.ListNonWAFAgentsByHostInProject(c.Context(), hostID, projectID)
		if err != nil {
			return nil, err
		}
		filtered := make([]repository.EBPFAgent, 0, len(agents))
		for _, agent := range agents {
			if agent.ProjectID == projectID {
				filtered = append(filtered, agent)
			}
		}
		return filtered, nil
	}

	return h.Repo.EBPF.ListAgentsByProject(c.Context(), projectID)
}

// resolveProjectAgentIDs returns all non-WAF agent IDs registered for the project,
// filtered to a specific host when ?host_id= is present.
func (h *HostPolicyHandler) resolveProjectAgentIDs(c fiber.Ctx) ([]string, error) {
	agents, err := h.resolveProjectAgentList(c)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(agents))
	for i, a := range agents {
		ids[i] = a.ID
	}
	return ids, nil
}

func severityNameToInt(name string) int {
	switch name {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}

// GetAggregateStatus returns online/firewall/trace status aggregated across all
// host agents in a project.
//
//	GET /api/projects/:id/host/aggregate/status
func (h *HostPolicyHandler) GetAggregateStatus(c fiber.Ctx) error {
	agents, err := h.resolveProjectAgentList(c)
	if err != nil {
		return err
	}

	const livenessWindow = 90 * time.Second
	type agentSummary struct {
		ID              string     `json:"id"`
		Name            string     `json:"name"`
		Online          bool       `json:"online"`
		FirewallRunning bool       `json:"firewall_running"`
		FirewallCapable bool       `json:"firewall_capable"`
		TraceRunning    bool       `json:"trace_running"`
		TraceCapable    bool       `json:"trace_capable"`
		LastSeen        *time.Time `json:"last_seen,omitempty"`
	}

	// Fetch all status payloads in one batch query instead of N round-trips.
	agentIDs := make([]string, len(agents))
	for i, a := range agents {
		agentIDs[i] = a.ID
	}
	statusMap, _ := h.Repo.EBPF.BatchLatestStatus(c.Context(), agentIDs)

	summaries := make([]agentSummary, 0, len(agents))
	var onlineCount, firewallCount, traceCount, firewallCapCount, traceCapCount int

	for _, a := range agents {
		online := a.LastSeen != nil && time.Since(*a.LastSeen) <= livenessWindow

		var firewallCap, traceCap bool
		if payload := statusMap[a.ID]; len(payload) > 0 {
			var wrapper map[string]json.RawMessage
			if err2 := json.Unmarshal(payload, &wrapper); err2 == nil {
				if ebpfRaw, ok := wrapper["ebpf"]; ok {
					var ebpfObj struct {
						Running bool `json:"running"`
					}
					if json.Unmarshal(ebpfRaw, &ebpfObj) == nil && ebpfObj.Running {
						firewallCap = true
					}
				}
				if traceRaw, ok := wrapper["trace"]; ok {
					var traceObj struct {
						Running bool `json:"running"`
					}
					if json.Unmarshal(traceRaw, &traceObj) == nil && traceObj.Running {
						traceCap = true
					}
				}
			}
		}

		effectiveFirewall := online && firewallCap
		effectiveTrace := online && traceCap

		if online {
			onlineCount++
		}
		if firewallCap {
			firewallCapCount++
		}
		if traceCap {
			traceCapCount++
		}
		if effectiveFirewall {
			firewallCount++
		}
		if effectiveTrace {
			traceCount++
		}
		summaries = append(summaries, agentSummary{
			ID:              a.ID,
			Name:            a.Name,
			Online:          online,
			FirewallRunning: effectiveFirewall,
			FirewallCapable: firewallCap,
			TraceRunning:    effectiveTrace,
			TraceCapable:    traceCap,
			LastSeen:        a.LastSeen,
		})
	}

	return c.JSON(fiber.Map{
		"total_agents":     len(agents),
		"agents_online":    onlineCount,
		"firewall_running": firewallCount,
		"firewall_capable": firewallCapCount,
		"trace_running":    traceCount,
		"trace_capable":    traceCapCount,
		"agents":           summaries,
	})
}

// GetAggregateMetrics returns metrics summed across all host agents in a project.
//
//	GET /api/projects/:id/host/aggregate/metrics
func (h *HostPolicyHandler) GetAggregateMetrics(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	m, err := h.Repo.EBPF.AggregateMetrics(c.Context(), agentIDs)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if m == nil {
		c.Set("Content-Type", "application/json")
		return c.Send([]byte("null"))
	}
	return c.JSON(m)
}

// GetAggregateFirewallEvents returns merged firewall events from all host agents in a project.
//
//	GET /api/projects/:id/host/aggregate/events?limit=N
func (h *HostPolicyHandler) GetAggregateFirewallEvents(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 50)
	events, err := h.Repo.EBPF.RecentEventsMulti(c.Context(), agentIDs, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if events == nil {
		events = []repository.EBPFEventRow{}
	}
	return c.JSON(fiber.Map{"events": events, "count": len(events)})
}

// GetAggregateTraceStats returns trace stats summed across all host agents in a project.
//
//	GET /api/projects/:id/host/aggregate/trace/stats
func (h *HostPolicyHandler) GetAggregateTraceStats(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	payload, err := h.Repo.EBPF.AggregateTraceStats(c.Context(), agentIDs)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	c.Set("Content-Type", "application/json")
	return c.Send(payload)
}

// GetAggregateTraceEvents returns merged trace events from all host agents in a project.
//
//	GET /api/projects/:id/host/aggregate/trace/events?limit=N&min_severity=high
func (h *HostPolicyHandler) GetAggregateTraceEvents(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	limit := boundedLimit(c, 50)
	minSev := severityNameToInt(c.Query("min_severity", "info"))
	events, err := h.Repo.EBPF.RecentTraceEventsMulti(c.Context(), agentIDs, minSev, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	if events == nil {
		events = []repository.TraceEventRow{}
	}
	return c.JSON(events)
}
