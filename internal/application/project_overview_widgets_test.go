package application

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/dashboard"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// okWAFOverview answers every WAF widget read with a small result.
type okWAFOverview struct {
	failingWAFOverview
	prev *domain.ProjectWAFSummary
}

func (o okWAFOverview) DBNow(context.Context) (time.Time, error) {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), nil
}
func (o okWAFOverview) SummarizeProjectBoth(context.Context, string, string, int, ...string) (*domain.ProjectWAFSummary, *domain.ProjectWAFSummary, error) {
	return &domain.ProjectWAFSummary{Window: "cur", Requests: 5, Blocks: 2}, o.prev, nil
}
func (okWAFOverview) TimelineForProject(context.Context, string, string, int, int, ...string) ([]domain.WAFTimelineBucket, error) {
	return []domain.WAFTimelineBucket{{}}, nil
}
func (okWAFOverview) TopCategoriesForProject(context.Context, string, string, int, int, ...string) ([]dashboard.CountRow, error) {
	return []dashboard.CountRow{{Label: "sqli", Count: 3}}, nil
}
func (okWAFOverview) TopIPsForProject(context.Context, string, string, int, int, bool, ...string) ([]dashboard.CountRow, error) {
	var rows []dashboard.CountRow
	for i, ip := range []string{"198.51.100.10", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6"} {
		rows = append(rows, dashboard.CountRow{Label: ip, Count: int64(10 - i)})
	}
	return rows, nil
}

// okHostOverview answers every host widget read with a small result.
type okHostOverview struct{ fakeHostOverview }

func (okHostOverview) ListAgentsForUser(context.Context, string, string, string) ([]domain.AgentWithHostInfo, error) {
	return []domain.AgentWithHostInfo{{}, {}}, nil
}
func (okHostOverview) FirewallDropsSummaryByMinutes(context.Context, []string, int) (map[string]int64, error) {
	return map[string]int64{"blocklist": 3, "egress": 1}, nil
}
func (okHostOverview) RecentEventsMulti(_ context.Context, ids []string, limit int) ([]domain.EBPFEventRow, error) {
	return []domain.EBPFEventRow{{SrcIP: "192.0.2.1"}}, nil
}
func (okHostOverview) AggregateTraceStatsSince(context.Context, []string, int) (json.RawMessage, error) {
	return json.RawMessage(`{"events":4}`), nil
}
func (okHostOverview) RecentTraceEventsMulti(_ context.Context, _ []string, minSeverity, limit int) ([]domain.TraceEventRow, error) {
	return []domain.TraceEventRow{{Severity: minSeverity, PID: limit}}, nil
}

type okHostList struct{}

func (okHostList) ListByProject(context.Context, string) ([]domain.Host, error) {
	return []domain.Host{{}, {}, {}}, nil
}

func overviewJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestProjectOverviewWidgetsWhenEveryReadWorks(t *testing.T) {
	now := time.Now()
	hosts := okHostOverview{fakeHostOverview{
		agents: []domain.EBPFAgent{{ID: "a1", LastSeen: &now}},
		status: map[string]json.RawMessage{"a1": json.RawMessage(`{"ebpf":{"running":true}}`)},
	}}
	svc := &ProjectOverview{WAF: okWAFOverview{}, Hosts: hosts, HostList: okHostList{}, Geo: fixedFirewallGeo{}}
	res, err := svc.Compute("p", "", "", 60, 300, 8)
	if err != nil {
		t.Fatal(err)
	}
	for key, w := range res.Widgets {
		if w.State != "ok" {
			t.Errorf("widget %s = %+v", key, w)
		}
	}
	if len(res.Widgets) != 14 {
		t.Errorf("%d widgets: %v", len(res.Widgets), res.Widgets)
	}
	got := map[string]any{
		"waf_summary": res.WAFSummary, "waf_summary_prev": res.WAFSummaryPrev, "waf_timeline": res.WAFTimeline,
		"waf_top_ips": res.WAFTopIPs, "waf_top_categories": res.WAFTopCategories, "waf_top_countries": res.WAFTopCountries,
		"waf_agents": res.WAFAgents, "host_agg_status": res.HostAggStatus, "host_agg_metrics": res.HostAggMetrics,
		"host_fw_drop_reasons": res.HostFWDropReasons, "host_firewall_events": res.HostFirewallEvents,
		"host_trace_stats": res.HostTraceStats, "host_trace_events": res.HostTraceEvents, "hosts": res.Hosts,
		"host_fw_drops_windowed": res.HostFWDropsWindowed,
	}
	want := map[string]string{
		"waf_summary":            "{\"window\":\"cur\",\"requests\":5,\"blocks\":2,\"allows\":0,\"monitors\":0,\"logs\":0,\"errors\":0,\"challenges\":0,\"block_rate\":0,\"avg_latency_us\":0,\"unique_ips\":0,\"unique_hosts\":0,\"agents_active\":0,\"semantic_triggers\":0,\"other_triggers\":0,\"ws_messages_blocked\":0,\"ws_messages_logged\":0,\"ws_handshake_rejected\":0}",
		"waf_summary_prev":       "{}",
		"waf_timeline":           "{\"buckets\":[{\"bucket_start\":\"0001-01-01T00:00:00Z\",\"requests\":0,\"blocks\":0,\"allows\":0,\"monitors\":0,\"errors\":0,\"logs\":0,\"challenges\":0}]}",
		"waf_top_ips":            "{\"dimension\":\"ips\",\"rows\":[{\"label\":\"198.51.100.10\",\"count\":10},{\"label\":\"203.0.113.1\",\"count\":9},{\"label\":\"203.0.113.2\",\"count\":8},{\"label\":\"203.0.113.3\",\"count\":7},{\"label\":\"203.0.113.4\",\"count\":6}]}",
		"waf_top_categories":     "{\"dimension\":\"categories\",\"rows\":[{\"label\":\"sqli\",\"count\":3}]}",
		"waf_top_countries":      "{\"dimension\":\"countries\",\"rows\":[{\"label\":\"GB\",\"code\":\"GB\",\"count\":39},{\"label\":\"US\",\"code\":\"US\",\"count\":10}]}",
		"waf_agents":             "{\"agents\":[{\"id\":\"\",\"name\":\"\",\"kind\":\"\",\"is_online\":false,\"created_at\":\"0001-01-01T00:00:00Z\",\"max_connections\":null,\"script_rules\":null},{\"id\":\"\",\"name\":\"\",\"kind\":\"\",\"is_online\":false,\"created_at\":\"0001-01-01T00:00:00Z\",\"max_connections\":null,\"script_rules\":null}],\"count\":2}",
		"host_agg_status":        "{\"agents_online\":1,\"firewall_capable\":1,\"firewall_running\":1,\"total_agents\":1,\"trace_capable\":0,\"trace_running\":0}",
		"host_agg_metrics":       "{\"rx_packets\":0,\"rx_bytes\":0,\"tx_packets\":0,\"tx_bytes\":0,\"dropped_packets\":0,\"dropped_bytes\":0,\"would_drop_packets\":0,\"would_drop_bytes\":0,\"state_table_full\":0,\"packet_parse_failures\":0,\"ratelimited_packets\":0,\"synflood_drops\":0,\"blocklist_drops\":0,\"allowlist_passes\":0,\"geoblock_drops\":0,\"conntrack_entries\":0,\"port_scan_drops\":0,\"port_policy_drops\":0,\"egress_ip_drops\":0,\"pps\":0,\"bps\":0,\"drop_rate_pct\":0,\"timestamp\":\"0001-01-01T00:00:00Z\"}",
		"host_fw_drop_reasons":   "{\"blocklist\":3,\"egress\":1}",
		"host_firewall_events":   "{\"count\":1,\"events\":[{\"src_ip\":\"192.0.2.1\",\"dst_ip\":\"\",\"src_port\":0,\"dst_port\":0,\"proto\":\"\",\"action\":\"\",\"reason\":\"\",\"pkt_len\":0,\"timestamp\":\"0001-01-01T00:00:00Z\"}]}",
		"host_trace_stats":       "{\"events\":4}",
		"host_trace_events":      "[{\"pid\":8,\"tid\":0,\"ppid\":0,\"uid\":0,\"gid\":0,\"event_type\":0,\"event_name\":\"\",\"category\":\"\",\"severity\":3,\"severity_name\":\"\",\"comm\":\"\",\"action\":0,\"action_name\":\"\",\"timestamp\":\"0001-01-01T00:00:00Z\"}]",
		"hosts":                  "{\"count\":3,\"hosts\":[{\"id\":\"\",\"project_id\":\"\",\"user_id\":\"\",\"name\":\"\",\"host_key_prefix\":\"\",\"status\":\"\",\"created_at\":\"0001-01-01T00:00:00Z\"},{\"id\":\"\",\"project_id\":\"\",\"user_id\":\"\",\"name\":\"\",\"host_key_prefix\":\"\",\"status\":\"\",\"created_at\":\"0001-01-01T00:00:00Z\"},{\"id\":\"\",\"project_id\":\"\",\"user_id\":\"\",\"name\":\"\",\"host_key_prefix\":\"\",\"status\":\"\",\"created_at\":\"0001-01-01T00:00:00Z\"}]}",
		"host_fw_drops_windowed": "4",
	}
	for name, w := range want {
		if g := overviewJSON(t, got[name]); g != w {
			t.Errorf("%s:\n got  %s\n want %s", name, g, w)
		}
	}
}

// With nothing to show, a widget is empty and its payload keeps the shape the dashboard reads.
func TestProjectOverviewWidgetsWhenNothingCameBack(t *testing.T) {
	svc := &ProjectOverview{WAF: emptyWAFOverview{}, Hosts: emptyHostOverview{}, HostList: emptyHostList{}}
	res, err := svc.Compute("p", "", "", 60, 300, 8)
	if err != nil {
		t.Fatal(err)
	}
	for key, w := range res.Widgets {
		if w.State != "empty" {
			t.Errorf("widget %s = %+v", key, w)
		}
	}
	got := map[string]any{
		"waf_summary": res.WAFSummary, "waf_summary_prev": res.WAFSummaryPrev, "waf_timeline": res.WAFTimeline,
		"waf_top_ips": res.WAFTopIPs, "waf_top_categories": res.WAFTopCategories, "waf_top_countries": res.WAFTopCountries,
		"waf_agents": res.WAFAgents, "host_agg_status": res.HostAggStatus, "host_agg_metrics": res.HostAggMetrics,
		"host_fw_drop_reasons": res.HostFWDropReasons, "host_firewall_events": res.HostFirewallEvents,
		"host_trace_stats": res.HostTraceStats, "host_trace_events": res.HostTraceEvents, "hosts": res.Hosts,
		"host_fw_drops_windowed": res.HostFWDropsWindowed,
	}
	want := map[string]string{
		"waf_timeline":           "{\"buckets\":null}",
		"waf_agents":             "{\"agents\":null,\"count\":0}",
		"host_fw_drop_reasons":   "{}",
		"host_trace_stats":       "{}",
		"host_trace_events":      "[]",
		"waf_top_ips":            "{\"dimension\":\"ips\",\"rows\":[]}",
		"waf_top_countries":      "{\"dimension\":\"countries\",\"rows\":[]}",
		"hosts":                  "{\"count\":0,\"hosts\":[]}",
		"waf_top_categories":     "{\"dimension\":\"categories\",\"rows\":null}",
		"host_agg_status":        "{\"agents_online\":0,\"firewall_capable\":0,\"firewall_running\":0,\"total_agents\":0,\"trace_capable\":0,\"trace_running\":0}",
		"host_firewall_events":   "{\"count\":0,\"events\":[]}",
		"host_fw_drops_windowed": "0",
	}
	for name, w := range want {
		if g := overviewJSON(t, got[name]); g != w {
			t.Errorf("%s:\n got  %s\n want %s", name, g, w)
		}
	}
}

type emptyWAFOverview struct{ failingWAFOverview }

func (emptyWAFOverview) DBNow(context.Context) (time.Time, error) { return time.Now(), nil }
func (emptyWAFOverview) SummarizeProjectBoth(context.Context, string, string, int, ...string) (*domain.ProjectWAFSummary, *domain.ProjectWAFSummary, error) {
	return &domain.ProjectWAFSummary{}, &domain.ProjectWAFSummary{}, nil
}
func (emptyWAFOverview) TimelineForProject(context.Context, string, string, int, int, ...string) ([]domain.WAFTimelineBucket, error) {
	return nil, nil
}
func (emptyWAFOverview) TopCategoriesForProject(context.Context, string, string, int, int, ...string) ([]dashboard.CountRow, error) {
	return nil, nil
}
func (emptyWAFOverview) TopIPsForProject(context.Context, string, string, int, int, bool, ...string) ([]dashboard.CountRow, error) {
	return nil, nil
}

type emptyHostOverview struct{ fakeHostOverview }

type emptyHostList struct{}

func (emptyHostList) ListByProject(context.Context, string) ([]domain.Host, error) { return nil, nil }
