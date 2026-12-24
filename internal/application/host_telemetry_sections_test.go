package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// sectionStore records every call a telemetry batch makes, in order.
type sectionStore struct {
	domain.HostTelemetryStore
	calls        []string
	progress     domain.TelemetryProgress
	failOn       map[string]error
	hostInfo     domain.AgentHostInfoRow
	status       json.RawMessage
	metrics      *domain.EBPFMetricsRow
	events       []domain.EBPFEventRow
	connections  []domain.EBPFConnectionRow
	bandwidth    []domain.EBPFBandwidthRow
	traceRows    []domain.TraceEventRow
	traceStats   json.RawMessage
	enforcement  []domain.EnforcementLogRow
	policyHits   map[int]int64
	policyHitBy  map[uint32]uint64
	agentProject string
	agentHost    string
}

func newSectionStore() *sectionStore {
	return &sectionStore{progress: domain.NewTelemetryProgress(), policyHits: map[int]int64{}, agentProject: "p1", agentHost: "h1"}
}

func (s *sectionStore) note(call string) error {
	s.calls = append(s.calls, call)
	return s.failOn[call]
}

func (s *sectionStore) BeginTelemetryBatch(context.Context, string, string, string, []byte) (*domain.TelemetryProgress, func(), error) {
	return &s.progress, func() {}, nil
}
func (s *sectionStore) GetAgentHostID(context.Context, string) string    { return s.agentHost }
func (s *sectionStore) GetAgentProjectID(context.Context, string) string { return s.agentProject }
func (s *sectionStore) UpdateAgentHostInfo(_ context.Context, _, _ string, h domain.AgentHostInfoRow) error {
	s.hostInfo = h
	return s.note("agent-host-info")
}
func (s *sectionStore) InsertStatus(_ context.Context, _, _ string, payload json.RawMessage) error {
	s.status = payload
	return s.note("status")
}
func (s *sectionStore) InsertMetrics(_ context.Context, _, _ string, m *domain.EBPFMetricsRow) error {
	s.metrics = m
	return s.note("metrics")
}
func (s *sectionStore) InsertEvents(_ context.Context, _ string, rows []domain.EBPFEventRow) error {
	s.events = rows
	return s.note("events")
}
func (s *sectionStore) InsertConnections(_ context.Context, _ string, rows []domain.EBPFConnectionRow) error {
	s.connections = rows
	return s.note("connections")
}
func (s *sectionStore) InsertBandwidth(_ context.Context, _ string, rows []domain.EBPFBandwidthRow) error {
	s.bandwidth = rows
	return s.note("bandwidth")
}
func (s *sectionStore) InsertTraceEvents(_ context.Context, _ string, rows []domain.TraceEventRow) error {
	s.traceRows = append(s.traceRows, rows...)
	return s.note("trace-events")
}
func (s *sectionStore) InsertTraceStats(_ context.Context, _, _ string, payload json.RawMessage) error {
	s.traceStats = payload
	return s.note("trace-stats")
}
func (s *sectionStore) InsertEnforcementLog(_ context.Context, _ string, rows []domain.EnforcementLogRow) error {
	s.enforcement = rows
	return s.note("enforcement")
}
func (s *sectionStore) IncrementTracePolicyHitCount(_ context.Context, _ string, id int, _ string, delta int64) error {
	s.policyHits[id] += delta
	return s.note(fmt.Sprintf("policy-hit-%d", id))
}
func (s *sectionStore) UpdateTracePolicyHitCounts(_ context.Context, _ string, hits map[uint32]uint64) error {
	s.policyHitBy = hits
	return s.note("policy-hit-counts")
}

type sectionBeats struct{ calls *[]string }

func (b sectionBeats) TouchHeartbeat(context.Context, string, string) error {
	*b.calls = append(*b.calls, "touch")
	return nil
}
func (b sectionBeats) UpdateHostInfo(context.Context, string, string, domain.AgentHostInfoRow) error {
	*b.calls = append(*b.calls, "host-info")
	return nil
}

const fullBatch = `{
 "batch_id": "b1",
 "telemetry_delivery": {"sent": 3},
 "telemetry_send_failures": 2,
 "host_info": {"hostname":"web1","os":"linux","os_version":"22.04","kernel_release":"6.1","arch":"amd64","cpu_count":4,
   "memory_total_bytes":8000,"virt_type":"kvm","agent_version":"2.3.0","agent_kind":"host","boot_time":1700000000,"ssh_ports":[22]},
 "ebpf_status": {"loaded": true},
 "trace_status": {"policies_total": 0},
 "metrics": {"rx_packets":10,"tx_bytes":20,"pps":10.6,"bps":3.2,"drop_rate_pct":1.5,"conntrack_entries":7},
 "events": [{"timestamp":"2026-01-02T03:04:05Z","src_ip":"1.2.3.4","dst_ip":"5.6.7.8","src_port":1,"dst_port":2,
   "proto":"tcp","action":"drop","reason":"blocklist","tcp_flags":"S","pkt_len":60,"rule_id":9}],
 "connections": [{"src_ip":"1.1.1.1","dst_ip":"2.2.2.2","src_port":3,"dst_port":4,"proto":"tcp","state":"est",
   "first_seen":"2026-01-02T03:00:00Z","last_seen":"2026-01-02T03:04:00Z","packets":5,"bytes":600}],
 "bandwidth": [{"ip":"1.2.3.4","ingress_bytes":5,"egress_bytes":6,"ingress_packets":7,"egress_packets":8,"ingress_bps":9,"egress_bps":10}],
 "trace_events": [
   {"timestamp":"2026-01-02T03:04:05Z","pid":10,"event_name":"execve","category":"process","severity":3,"severity_name":"high","comm":"ps","description":"ran ps"},
   {"timestamp":"2026-01-02T03:04:06Z","pid":11,"event_name":"openat","category":"file","severity":0,"severity_name":"info","comm":"cat","filename":"/etc/hostname"}
 ],
 "trace_stats": {"events": 5},
 "enforcement": [
   {"timestamp":"2026-01-02T03:04:05Z","policy_id":3,"policy_name":"p3","action":"kill","success":true,"event":{"x":1},"mitre_technique_id":"T1059","severity":"high"},
   {"timestamp":"2026-01-02T03:04:06Z","policy_id":3,"policy_name":"p3","action":"kill","success":false,"mode":"deferred_outcome","failure_reason":"gone"},
   {"timestamp":"2026-01-02T03:04:07Z","policy_id":0,"policy_name":"none","action":"alert","success":true,"mode":"bpf"},
   {"timestamp":"2026-01-02T03:04:08Z","policy_id":4,"policy_name":"p4","action":"alert","success":true}
 ],
 "rule_stats": {"trace_policies": [{"policy_id": 3, "hit_count": 5}, {"policy_id": 4, "hit_count": 0}]}
}`

func newSectionIngest(store *sectionStore) (*HostTelemetryIngest, *fakeRules, *fakeIncidents) {
	rules := &fakeRules{}
	incidents := &fakeIncidents{}
	repeats, _ := newRepeatTestCap()
	svc := &HostTelemetryIngest{
		Telemetry: store, Hosts: sectionBeats{&store.calls}, Rules: rules, Incidents: incidents,
		FirewallHits: &fakeMerger{}, repeats: repeats,
	}
	return svc, rules, incidents
}

func TestIngestStoresEverySectionOfABatch(t *testing.T) {
	store := newSectionStore()
	svc, rules, incidents := newSectionIngest(store)
	if err := svc.IngestJSON(context.Background(), "p1", "a1", "", []byte(fullBatch)); err != nil {
		t.Fatal(err)
	}

	wantCalls := []string{
		"touch", "agent-host-info", "host-info", "status", "metrics", "events", "connections", "bandwidth",
		"trace-events", "trace-stats", "enforcement", "policy-hit-3", "policy-hit-4", "policy-hit-counts",
	}
	got := append([]string(nil), store.calls...)
	// The two policy hit counts come from a map: either order is right.
	if len(got) == len(wantCalls) && got[11] == "policy-hit-4" && got[12] == "policy-hit-3" {
		got[11], got[12] = got[12], got[11]
	}
	if !reflect.DeepEqual(got, wantCalls) {
		t.Fatalf("calls\n got %v\nwant %v", got, wantCalls)
	}

	if h := store.hostInfo; h.Hostname != "web1" || h.OSVersion != "22.04" || h.Kernel != "6.1" || h.CPUCount != 4 ||
		h.MemoryTotal != 8000 || h.VirtType != "kvm" || h.Version != "2.3.0" || h.Kind != "host" || h.BootUnix != 1700000000 {
		t.Errorf("host info row %+v", h)
	}
	if !strings.Contains(string(store.hostInfo.Raw), `"ssh_ports":[22]`) {
		t.Errorf("host info keeps the agent's own bytes, got %s", store.hostInfo.Raw)
	}

	var status map[string]map[string]any
	if err := json.Unmarshal(store.status, &status); err != nil {
		t.Fatal(err)
	}
	if status["ebpf"]["loaded"] != true || status["ebpf"]["telemetry_send_failures"] != float64(2) ||
		status["trace"]["telemetry_delivery"] == nil {
		t.Errorf("status %s", store.status)
	}

	if m := store.metrics; m.RxPackets != 10 || m.TxBytes != 20 || m.PPS != 11 || m.BPS != 3 || m.DropRatePct != 1.5 || m.ConntrackEntries != 7 {
		t.Errorf("metrics row %+v", m)
	}
	if len(store.events) != 1 || store.events[0].SrcIP != "1.2.3.4" || store.events[0].RuleID != 9 || store.events[0].PktLen != 60 ||
		store.events[0].EventTime.Format("2006-01-02T15:04:05Z") != "2026-01-02T03:04:05Z" {
		t.Errorf("events %+v", store.events)
	}
	if len(store.connections) != 1 || store.connections[0].State != "est" || store.connections[0].Bytes != 600 ||
		store.connections[0].LastSeen.Format("15:04") != "03:04" {
		t.Errorf("connections %+v", store.connections)
	}
	if len(store.bandwidth) != 1 || store.bandwidth[0].EgressBPS != 10 || store.bandwidth[0].IngressPackets != 7 {
		t.Errorf("bandwidth %+v", store.bandwidth)
	}

	// The process event is kept; the quiet file event is dropped as noise.
	if len(store.traceRows) != 1 || store.traceRows[0].EventName != "execve" || store.traceRows[0].Comm != "ps" {
		t.Errorf("trace rows %+v", store.traceRows)
	}
	if len(incidents.upserts) != 1 || incidents.upserts[0].ProjectID != "p1" || incidents.upserts[0].AgentID != "a1" ||
		incidents.upserts[0].Comm != "ps" || incidents.upserts[0].Severity != 3 {
		t.Errorf("incidents %+v", incidents.upserts)
	}
	if rules.hits == nil {
		t.Error("rule hit counts were not written for the batch")
	}
	if string(store.traceStats) != `{"events": 5}` {
		t.Errorf("trace stats %s", store.traceStats)
	}

	if len(store.enforcement) != 4 {
		t.Fatalf("enforcement rows %d, want 4", len(store.enforcement))
	}
	if r := store.enforcement[0]; r.Mode != "userspace" || r.MITRETechniqueID != "T1059" || r.Severity != "high" || string(r.EventData) != `{"x":1}` {
		t.Errorf("first enforcement row %+v", r)
	}
	if store.enforcement[1].Mode != "deferred_outcome" || store.enforcement[2].Mode != "bpf" {
		t.Errorf("enforcement modes %q %q", store.enforcement[1].Mode, store.enforcement[2].Mode)
	}
	if want := map[int]int64{3: 1, 4: 1}; !reflect.DeepEqual(store.policyHits, want) {
		t.Errorf("policy hit increments %v, want %v (deferred outcomes and policy 0 do not count)", store.policyHits, want)
	}
	if want := map[uint32]uint64{3: 5}; !reflect.DeepEqual(store.policyHitBy, want) {
		t.Errorf("policy hit counts %v, want %v", store.policyHitBy, want)
	}
	for _, section := range []string{"firewall", "trace", "enforcement"} {
		if !store.progress.Done(section) {
			t.Errorf("section %s not marked stored", section)
		}
	}
}

func TestIngestReturnsLastSectionErrorAndKeepsGoing(t *testing.T) {
	store := newSectionStore()
	store.failOn = map[string]error{
		"events":       errors.New("events down"),
		"bandwidth":    errors.New("bandwidth down"),
		"trace-events": errors.New("trace down"),
		"enforcement":  errors.New("enforcement down"),
	}
	svc, rules, incidents := newSectionIngest(store)
	err := svc.IngestJSON(context.Background(), "p1", "a1", "h1", []byte(fullBatch))
	if err == nil || err.Error() != "enforcement down" {
		t.Fatalf("error %v, want the last failing section's", err)
	}
	for _, call := range []string{"connections", "trace-stats", "policy-hit-counts"} {
		if !containsCall(store.calls, call) {
			t.Errorf("section %s skipped after an earlier failure", call)
		}
	}
	for _, section := range []string{"firewall", "trace", "enforcement"} {
		if store.progress.Done(section) {
			t.Errorf("section %s marked stored although its write failed", section)
		}
	}
	if rules.hits != nil || len(incidents.upserts) != 0 {
		t.Error("hit counts or incidents were written for a trace batch that was not stored")
	}
	if containsCall(store.calls, "policy-hit-3") {
		t.Error("policy hit counts were written for an enforcement batch that was not stored")
	}
}

func TestIngestSkipsSectionsAlreadyStored(t *testing.T) {
	store := newSectionStore()
	for _, section := range []string{"firewall", "trace", "enforcement"} {
		store.progress.Mark(section)
	}
	svc, _, _ := newSectionIngest(store)
	if err := svc.IngestJSON(context.Background(), "p1", "a1", "h1", []byte(fullBatch)); err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{"events", "trace-events", "enforcement"} {
		if containsCall(store.calls, call) {
			t.Errorf("section %s written again on a retried batch", call)
		}
	}
	if !containsCall(store.calls, "connections") || !containsCall(store.calls, "bandwidth") {
		t.Error("sections without a progress mark are written on every attempt")
	}
}

// An agent that runs neither part sends its host info alone, which still replaces the status.
func TestIngestStoresAFirewallLeftOutAsStopped(t *testing.T) {
	for name, tc := range map[string]struct{ batch, status string }{
		"neither part": {`{"host_info":{"hostname":"web1"}}`, `{"ebpf":{"running":false}}`},
		"tracing only": {`{"host_info":{"hostname":"web1"},"trace_status":{"running":true}}`,
			`{"ebpf":{"running":false},"trace":{"running":true}}`},
		"firewall only":     {`{"host_info":{"hostname":"web1"},"ebpf_status":{"running":true}}`, `{"ebpf":{"running":true}}`},
		"events, no status": {`{"metrics":{"pps":1}}`, ``},
	} {
		store := newSectionStore()
		svc, _, _ := newSectionIngest(store)
		if err := svc.IngestJSON(context.Background(), "p1", "a1", "h1", []byte(tc.batch)); err != nil {
			t.Fatal(name, err)
		}
		if string(store.status) != tc.status {
			t.Errorf("%s: stored %q, want %q", name, store.status, tc.status)
		}
	}
}

func containsCall(calls []string, want string) bool { return slices.Contains(calls, want) }
