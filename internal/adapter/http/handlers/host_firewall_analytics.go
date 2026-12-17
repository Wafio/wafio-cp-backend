package handlers

import (
	"context"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/application"
)

// firewallAnalytics returns the handler's analytics service, built on first
// use from the handler's dependencies.
func (h *HostPolicyHandler) firewallAnalytics() *application.FirewallAnalytics {
	h.analyticsOnce.Do(func() { h.analytics = NewFirewallAnalytics(h.Repo, h.GeoEnricher) })
	return h.analytics
}

// NewFirewallAnalytics wires the Firewall analytics service to the
// repositories. The port-policy count reads the desired state the same way
// the policy handlers do.
func NewFirewallAnalytics(repo *repository.Repository, geoEnricher GeoEnricher) *application.FirewallAnalytics {
	svc := &application.FirewallAnalytics{
		Geo:          geoEnricher,
		PortPolicies: portPolicyCounter{h: &HostPolicyHandler{Repo: repo}},
	}
	if repo != nil {
		svc.Store = repo.EBPF
	}
	return svc
}

// StartFirewallCacheWarmer starts the Firewall analytics cache warmer.
func (h *HostPolicyHandler) StartFirewallCacheWarmer(ctx context.Context) {
	h.firewallAnalytics().StartFirewallCacheWarmer(ctx)
}

// portPolicyCounter implements domain.FirewallPortPolicyCounter on the
// eBPF desired state, which the application layer cannot decode.
type portPolicyCounter struct{ h *HostPolicyHandler }

func (p portPolicyCounter) PortPolicyCount(ctx context.Context, agentID string) (int, error) {
	s, err := p.h.readState(ctx, agentID)
	if err != nil {
		return 0, err
	}
	return len(s.PortPolicies), nil
}

// GetFirewallTopIPs returns the top source IPs by firewall drop count for all
// host agents in the project, with per-reason breakdown and GeoIP enrichment.
//
// GET /api/projects/:id/host/firewall/top-ips?limit=20&range=24h
func (h *HostPolicyHandler) GetFirewallTopIPs(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	limit, _ := strconv.Atoi(c.Query("limit", "20"))
	if limit < 1 || limit > 100 {
		limit = 20
	}

	window := application.ParseFirewallRange(c.Query("range", "all"), time.Now().UTC())

	analytics := h.firewallAnalytics()
	analytics.NoteViewed(c.Params("id"))
	jsonBytes, err := analytics.TopIPs(c.Context(), c.Params("id"), agentIDs, window, limit)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	c.Set("Content-Type", "application/json")
	return c.Send(jsonBytes)
}

// GetFirewallDropsSummary returns total drop counts per reason from the historical event log.
//
// GET /api/projects/:id/host/firewall/drops-summary
func (h *HostPolicyHandler) GetFirewallDropsSummary(c fiber.Ctx) error {
	agentIDs, err := h.resolveProjectAgentIDs(c)
	if err != nil {
		return err
	}
	window := application.ParseFirewallRange(c.Query("range", "all"), time.Now().UTC())
	var counts map[string]int64
	if len(agentIDs) > 0 {
		counts, err = h.Repo.EBPF.FirewallDropsSummaryRange(c.Context(), agentIDs, window.SinceTs, 0)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to load firewall drop summary"})
		}
	}
	// Every documented reason, also when the store returns fewer (none
	// without a host event store).
	return c.JSON(fiber.Map{"drops": application.MergeFirewallDropsSummary(counts)})
}

// GetFirewallAnalytics returns executive-level analytics for the firewall dashboard.
//
// GET /api/projects/:id/host/firewall/analytics?range=24h&agent_id=xxx&host_id=yyy
func (h *HostPolicyHandler) GetFirewallAnalytics(c fiber.Ctx) error {
	agents, err := h.resolveProjectAgentList(c)
	if err != nil {
		return err
	}

	window := application.ParseFirewallRange(c.Query("range", "all"), time.Now().UTC())
	analytics := h.firewallAnalytics()
	analytics.NoteViewed(c.Params("id"))

	jsonBytes, err := analytics.Analytics(c.Context(), c.Params("id"), agents, window)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to compute analytics"})
	}

	c.Set("Content-Type", "application/json")
	return c.Send(jsonBytes)
}
