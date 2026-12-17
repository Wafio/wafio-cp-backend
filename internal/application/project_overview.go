package application

// ProjectOverview computes the project Overview dashboard (moved from
// WAFAgentHandler.computeOverview in internal/adapter/http/handlers).

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/dashboard"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// ProjectOverview reads the Overview widgets through the domain ports. Geo
// is optional; without it the top-countries widget has no country codes.
type ProjectOverview struct {
	WAF      domain.WAFOverviewStore
	Hosts    domain.HostOverviewStore
	HostList domain.HostListStore
	Geo      domain.GeoEnricher
}

// OverviewWidget is the load state of one Overview widget.
type OverviewWidget struct {
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
}

// OverviewResult is the GET /api/projects/:id/overview response.
type OverviewResult struct {
	WAFWindowStart      time.Time                 `json:"waf_window_start"`
	WAFWindowEnd        time.Time                 `json:"waf_window_end"`
	GeneratedAt         time.Time                 `json:"generated_at"`
	Widgets             map[string]OverviewWidget `json:"widgets"`
	WAFSummary          any                       `json:"waf_summary"`
	WAFSummaryPrev      any                       `json:"waf_summary_prev"`
	WAFTimeline         any                       `json:"waf_timeline"`
	WAFTopIPs           any                       `json:"waf_top_ips"`
	WAFTopCategories    any                       `json:"waf_top_categories"`
	WAFTopCountries     any                       `json:"waf_top_countries"`
	WAFAgents           any                       `json:"waf_agents"`
	HostAggStatus       any                       `json:"host_agg_status"`
	HostAggMetrics      any                       `json:"host_agg_metrics"`
	HostFWDropsWindowed int64                     `json:"host_fw_drops_windowed"`
	HostFWDropReasons   map[string]int64          `json:"host_fw_drop_reasons"`
	HostFirewallEvents  any                       `json:"host_firewall_events"`
	HostTraceStats      any                       `json:"host_trace_stats"`
	HostTraceEvents     any                       `json:"host_trace_events"`
	Hosts               any                       `json:"hosts"`
}

// Compute fetches all Overview widgets in parallel goroutines. A failed
// query marks its widget "unavailable"; Compute itself does not fail.
func (s *ProjectOverview) Compute(projectID, hostID, wafAgentID string, minutes, bucketSecs, limit int) (*OverviewResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// The window ends on the database clock, which the rollups follow. With the database down every
	// widget fails anyway, so the control plane clock stands in.
	windowEnd, err := s.WAF.DBNow(ctx)
	if err != nil {
		windowEnd = time.Now()
	}
	windowEnd = windowEnd.UTC()
	ctx = domain.WithWAFWindowEnd(ctx, windowEnd)

	q := &overviewQuery{
		svc: s, projectID: projectID, hostID: hostID, wafAgentID: wafAgentID,
		minutes: minutes, bucketSecs: overviewBucketSecs(bucketSecs, minutes), limit: limit,
	}
	q.loadHostAgents(ctx)
	q.res.GeneratedAt = time.Now().UTC()
	q.res.WAFWindowEnd = windowEnd
	q.res.WAFWindowStart = windowEnd.Add(-time.Duration(minutes) * time.Minute)
	q.res.Widgets = make(map[string]OverviewWidget)

	var wg sync.WaitGroup
	for _, w := range []struct {
		name string
		run  func(context.Context)
	}{
		{"waf-summary", q.wafSummary},
		{"waf-timeline", q.wafTimeline},
		{"waf-top-categories", q.wafTopCategories},
		{"waf-top-ips-countries", q.wafTopIPsAndCountries},
		{"waf-agents", q.wafAgents},
		{"host-agg-status", q.hostAggStatus},
		{"host-agg-metrics", q.hostAggMetrics},
		{"host-fw-drops", q.hostFWDrops},
		{"host-fw-events", q.hostFWEvents},
		{"host-trace-stats", q.hostTraceStats},
		{"host-trace-events+hosts", q.hostTraceEventsAndHosts},
	} {
		wg.Add(1)
		q.goTimed(&wg, w.name, func() { w.run(ctx) })
	}
	wg.Wait()
	return &q.res, nil
}

// overviewBucketSecs picks the bucket size of the timeline: a 30-day window
// would otherwise group 8640 buckets. Only the default size is adapted.
func overviewBucketSecs(bucketSecs, minutes int) int {
	if bucketSecs > 0 && bucketSecs != 300 {
		return bucketSecs
	}
	switch {
	case minutes > 10080: // >7 days → 1-day buckets (max ~42)
		return 86400
	case minutes > 1440: // >1 day → 1-hour buckets (max 30)
		return 3600
	case minutes > 360: // >6 hours → 15-min buckets (max 96)
		return 900
	}
	return 300
}

// overviewQuery is one Compute call: the request, the host agents it resolved once, and the
// result the widget goroutines fill in.
type overviewQuery struct {
	svc                           *ProjectOverview
	projectID, hostID, wafAgentID string
	minutes, bucketSecs, limit    int

	hostAgents    []domain.EBPFAgent
	hostAgentsErr error
	hostAgentIDs  []string

	mu  sync.Mutex
	res OverviewResult
}

// loadHostAgents resolves the host agents that the status, metrics and event widgets share.
func (q *overviewQuery) loadHostAgents(ctx context.Context) {
	if q.hostID != "" {
		// hostID reaches here from the request; scope it to the project or a
		// host id from another tenant resolves to that tenant's agent.
		q.hostAgents, q.hostAgentsErr = q.svc.Hosts.ListNonWAFAgentsByHostInProject(ctx, q.hostID, q.projectID)
	} else {
		q.hostAgents, q.hostAgentsErr = q.svc.Hosts.ListAgentsByProject(ctx, q.projectID)
	}
	q.hostAgentIDs = make([]string, len(q.hostAgents))
	for i, a := range q.hostAgents {
		q.hostAgentIDs[i] = a.ID
	}
}

// hostErr is the error of a host widget: a failed agent lookup fails every one of them.
func (q *overviewQuery) hostErr(err error) error {
	if q.hostAgentsErr != nil {
		return q.hostAgentsErr
	}
	return err
}

func (q *overviewQuery) set(dst *any, v any) {
	q.mu.Lock()
	*dst = v
	q.mu.Unlock()
}

func (q *overviewQuery) status(key string, err error, empty bool) {
	value := OverviewWidget{State: "ok"}
	if err != nil {
		value = OverviewWidget{State: "unavailable", Message: "Data query failed"}
	} else if empty {
		value.State = "empty"
	}
	q.mu.Lock()
	q.res.Widgets[key] = value
	q.mu.Unlock()
}

// goTimed launches fn in a goroutine and logs if it exceeds 200ms.
func (q *overviewQuery) goTimed(wg *sync.WaitGroup, name string, fn func()) {
	go func() {
		defer wg.Done()
		t0 := time.Now()
		fn()
		if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
			log.Printf("[overview-timing] %s took %s (minutes=%d)", name, elapsed.Round(time.Millisecond), q.minutes)
		}
	}()
}

// wafSummary reads the current and previous window; both queries share fixed window boundaries.
func (q *overviewQuery) wafSummary(ctx context.Context) {
	cur, prev, err := q.svc.WAF.SummarizeProjectBoth(ctx, q.projectID, q.wafAgentID, q.minutes, q.hostID)
	currentErr := err
	if cur != nil {
		currentErr = nil
	}
	q.status("waf_summary", currentErr, cur != nil && cur.Requests == 0)
	q.status("waf_summary_prev", err, prev != nil && prev.Requests == 0)
	if cur != nil {
		q.set(&q.res.WAFSummary, cur)
	}
	if prev != nil {
		q.set(&q.res.WAFSummaryPrev, prev)
	} else {
		q.set(&q.res.WAFSummaryPrev, map[string]any{})
	}
}

func (q *overviewQuery) wafTimeline(ctx context.Context) {
	rows, err := q.svc.WAF.TimelineForProject(ctx, q.projectID, q.wafAgentID, q.minutes, q.bucketSecs, q.hostID)
	q.status("waf_timeline", err, len(rows) == 0)
	if err == nil {
		q.set(&q.res.WAFTimeline, map[string]any{"buckets": rows})
	} else {
		q.set(&q.res.WAFTimeline, map[string]any{"buckets": []any{}})
	}
}

func (q *overviewQuery) wafTopCategories(ctx context.Context) {
	rows, err := q.svc.WAF.TopCategoriesForProject(ctx, q.projectID, q.wafAgentID, q.minutes, 5, q.hostID)
	q.status("waf_top_categories", err, len(rows) == 0)
	if err == nil {
		q.set(&q.res.WAFTopCategories, map[string]any{"dimension": "categories", "rows": rows})
	} else {
		q.set(&q.res.WAFTopCategories, map[string]any{"dimension": "categories", "rows": []any{}})
	}
}

// wafTopIPsAndCountries sets the top IPs and the top countries (the IPs enriched with GeoIP) from
// one query.
func (q *overviewQuery) wafTopIPsAndCountries(ctx context.Context) {
	ips, err := q.svc.WAF.TopIPsForProject(ctx, q.projectID, q.wafAgentID, q.minutes, 50, true, q.hostID)
	q.status("waf_top_ips", err, len(ips) == 0)
	q.status("waf_top_countries", err, len(ips) == 0)
	if err != nil || len(ips) == 0 {
		q.set(&q.res.WAFTopIPs, map[string]any{"dimension": "ips", "rows": []any{}})
		q.set(&q.res.WAFTopCountries, map[string]any{"dimension": "countries", "rows": []any{}})
		return
	}
	// Top-5 IPs directly from the same result (no extra query).
	top5 := ips
	if len(top5) > 5 {
		top5 = top5[:5]
	}
	q.set(&q.res.WAFTopIPs, map[string]any{"dimension": "ips", "rows": top5})

	rows := dashboard.SummarizeCountries(ips, func(ip string) string {
		if q.svc.Geo == nil {
			return ""
		}
		_, country, _, _, _ := q.svc.Geo.Enrich(ip)
		return country
	}, 10)
	q.set(&q.res.WAFTopCountries, map[string]any{"dimension": "countries", "rows": rows})
}

func (q *overviewQuery) wafAgents(ctx context.Context) {
	rows, err := q.svc.Hosts.ListAgentsForUser(ctx, "", q.projectID, "waf")
	q.status("waf_agents", err, len(rows) == 0)
	if err == nil {
		q.set(&q.res.WAFAgents, map[string]any{"agents": rows, "count": len(rows)})
	} else {
		q.set(&q.res.WAFAgents, map[string]any{"agents": []any{}, "count": 0})
	}
}

// hostAggStatus counts the host agents that are online and the firewall and trace components that
// run on them. It reuses the agents resolved at the start, with no extra PG query.
func (q *overviewQuery) hostAggStatus(ctx context.Context) {
	const livenessWindow = 90 * time.Second
	statusMap, err := q.svc.Hosts.BatchLatestStatus(ctx, q.hostAgentIDs)
	err = q.hostErr(err)
	q.status("host_agg_status", err, len(statusMap) == 0)
	if err != nil {
		return
	}
	var online, fwRun, fwCap, trRun, trCap int
	for _, a := range q.hostAgents {
		isOnline := a.LastSeen != nil && time.Since(*a.LastSeen) <= livenessWindow
		fw, tr := runningComponents(statusMap[a.ID])
		if isOnline {
			online++
		}
		if fw {
			fwCap++
		}
		if tr {
			trCap++
		}
		if isOnline && fw {
			fwRun++
		}
		if isOnline && tr {
			trRun++
		}
	}
	q.set(&q.res.HostAggStatus, map[string]any{
		"total_agents":     len(q.hostAgents),
		"agents_online":    online,
		"firewall_running": fwRun,
		"firewall_capable": fwCap,
		"trace_running":    trRun,
		"trace_capable":    trCap,
	})
}

// runningComponents reads from the last status payload of a host agent whether its firewall (ebpf)
// and its trace run.
func runningComponents(payload json.RawMessage) (firewall, trace bool) {
	if len(payload) == 0 {
		return false, false
	}
	var wrapper map[string]json.RawMessage
	if json.Unmarshal(payload, &wrapper) != nil {
		return false, false
	}
	return componentRunning(wrapper["ebpf"]), componentRunning(wrapper["trace"])
}

func componentRunning(raw json.RawMessage) bool {
	var o struct {
		Running bool `json:"running"`
	}
	return json.Unmarshal(raw, &o) == nil && o.Running
}

func (q *overviewQuery) hostAggMetrics(ctx context.Context) {
	m, err := q.svc.Hosts.AggregateMetrics(ctx, q.hostAgentIDs)
	err = q.hostErr(err)
	q.status("host_agg_metrics", err, len(q.hostAgentIDs) == 0)
	if err != nil {
		return
	}
	q.set(&q.res.HostAggMetrics, m)
}

// hostFWDrops reads the firewall drops and the breakdown per reason.
func (q *overviewQuery) hostFWDrops(ctx context.Context) {
	reasons, err := q.svc.Hosts.FirewallDropsSummaryByMinutes(ctx, q.hostAgentIDs, q.minutes)
	err = q.hostErr(err)
	q.status("host_fw_drops", err, len(reasons) == 0)
	if err != nil {
		return
	}
	if reasons == nil {
		reasons = map[string]int64{}
	}
	var total int64
	for _, v := range reasons {
		total += v
	}
	q.mu.Lock()
	q.res.HostFWDropsWindowed = total
	q.res.HostFWDropReasons = reasons
	q.mu.Unlock()
}

func (q *overviewQuery) hostFWEvents(ctx context.Context) {
	events, err := q.svc.Hosts.RecentEventsMulti(ctx, q.hostAgentIDs, q.limit)
	err = q.hostErr(err)
	q.status("host_firewall_events", err, len(events) == 0)
	if err != nil || events == nil {
		events = []domain.EBPFEventRow{}
	}
	q.set(&q.res.HostFirewallEvents, map[string]any{"events": events, "count": len(events)})
}

// hostTraceStats reads the trace stats of the window (from host_security_events).
func (q *overviewQuery) hostTraceStats(ctx context.Context) {
	payload, err := q.svc.Hosts.AggregateTraceStatsSince(ctx, q.hostAgentIDs, q.minutes)
	err = q.hostErr(err)
	q.status("host_trace_stats", err, len(q.hostAgentIDs) == 0)
	if err == nil {
		q.set(&q.res.HostTraceStats, json.RawMessage(payload))
	} else {
		q.set(&q.res.HostTraceStats, map[string]any{})
	}
}

// hostTraceEventsAndHosts reads the trace events and the host list side by side.
func (q *overviewQuery) hostTraceEventsAndHosts(ctx context.Context) {
	var inner sync.WaitGroup
	inner.Add(2)
	go func() {
		defer inner.Done()
		events, err := q.svc.Hosts.RecentTraceEventsMulti(ctx, q.hostAgentIDs, 3, q.limit)
		err = q.hostErr(err)
		q.status("host_trace_events", err, len(events) == 0)
		if err != nil || events == nil {
			events = []domain.TraceEventRow{}
		}
		q.set(&q.res.HostTraceEvents, events)
	}()
	go func() {
		defer inner.Done()
		rows, err := q.svc.HostList.ListByProject(ctx, q.projectID)
		q.status("hosts", err, len(rows) == 0)
		if err != nil || rows == nil {
			rows = []domain.Host{}
		}
		q.set(&q.res.Hosts, map[string]any{"hosts": rows, "count": len(rows)})
	}()
	inner.Wait()
}
