package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	gojson "github.com/goccy/go-json"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/lru"
)

// resyncInFlight prevents two heartbeats from triggering concurrent
// policy replays for the same agent.
var resyncInFlight sync.Map // map[string]struct{}

// HostTelemetryIngest writes one agent telemetry batch, pushed over the agent gRPC stream or the
// legacy HTTP ingest route, through the domain ports. Every store field is required. Policies is
// the live agent gRPC server; nil makes the trace-policy resync log a warning instead.
type HostTelemetryIngest struct {
	Telemetry    domain.HostTelemetryStore
	Hosts        domain.HostHeartbeatStore
	Rules        domain.TraceRuleStore
	Incidents    domain.IncidentStore
	FirewallHits domain.FirewallRuleHitMerger
	Policies     domain.TracePolicyPusher
	// ForwardFilters delivers trace forwarding filters to host agents: the live agent gRPC
	// server; nil (HTTP ingest) sends none, so those agents send every event.
	ForwardFilters domain.TraceForwardFilterPusher

	// forward tracks which filter each agent should hold (trace_forward_filter.go).
	forward traceForwardSync

	// hostTouch: host id → unix nanos of the last TouchHeartbeat from a
	// batch (hostHeartbeatTouchEvery).
	hostTouch sync.Map

	// refused: agent id and event id → when a batch holding that event, its outcome still to
	// come, was last refused. Past refusedEventsMax the oldest goes, and its update is not held.
	refusedOnce sync.Once
	refused     *lru.Cache[time.Time]

	// repeats is the trace repeat cap's state (trace_repeat_cap.go); nil
	// uses the state every such service shares.
	repeats *traceRepeatCap

	// Test hooks replacing InsertTraceEvents / InsertEnforcementLog.
	traceAdmission       func(context.Context, string, []domain.TraceEventRow) error
	enforcementAdmission func(context.Context, string, []domain.EnforcementLogRow) error
}

// refusalHold is how long the outcome update of a refused event waits: the agent sends that
// batch again after 2 s, and an update admitted before then would find no event and be lost.
const refusalHold = 2 * time.Second

const refusedEventsMax = 16384

// refusedEventIDMax keeps an agent from filling memory with long ids; those of our agents are
// far shorter. The update of a longer one is not held.
const refusedEventIDMax = 256

var errBehindRefusal = errors.New("outcome updates wait for a refused batch")

func (s *HostTelemetryIngest) refusedEvents() *lru.Cache[time.Time] {
	s.refusedOnce.Do(func() { s.refused = lru.New[time.Time](refusedEventsMax) })
	return s.refused
}

// awaitsOutcome reports whether an update for this event is still to come.
func awaitsOutcome(row domain.TraceEventRow) bool {
	return !row.OutcomeUpdate && row.EventID != "" && row.SignalOutcome == "requested"
}

// behindRefusal says whether a batch must wait: it updates an event of a refused batch that it
// does not carry itself. A batch without an id (HTTP, older agents) is never sent again, so
// none waits.
func (s *HostTelemetryIngest) behindRefusal(agentID, batchID string, rows []domain.TraceEventRow) bool {
	if batchID == "" {
		return false
	}
	var carried map[string]struct{} // the events of this batch, once an update must know them
	for _, update := range rows {
		if !update.OutcomeUpdate || len(update.EventID) > refusedEventIDMax {
			continue
		}
		held := false
		s.refusedEvents().Get(agentID+"\x00"+update.EventID, func(at *time.Time) { held = time.Since(*at) < refusalHold })
		if !held {
			continue
		}
		if carried == nil {
			carried = make(map[string]struct{})
			for _, row := range rows {
				if !row.OutcomeUpdate {
					carried[row.EventID] = struct{}{}
				}
			}
		}
		if _, ok := carried[update.EventID]; !ok {
			return true
		}
	}
	return false
}

// noteAdmission records which events still waiting for an outcome were refused, and forgets
// them once admitted.
func (s *HostTelemetryIngest) noteAdmission(agentID, batchID string, rows []domain.TraceEventRow, refused bool) {
	if batchID == "" {
		return
	}
	now := time.Now()
	for _, row := range rows {
		if !awaitsOutcome(row) || len(row.EventID) > refusedEventIDMax {
			continue
		}
		key := agentID + "\x00" + row.EventID
		if refused {
			s.refusedEvents().Update(key, func(at *time.Time, _ bool) { *at = now })
		} else {
			s.refusedEvents().Delete(key)
		}
	}
}

// hostHeartbeatTouchEvery is how often telemetry batches mark their host
// seen (hosts.last_seen). Every batch used to, about one UPDATE a second per
// host while events flow; the offline sweep waits 90 s
// (repository.HostOfflineThreshold) and the stream heartbeat marks the host
// seen every 30 s as well.
const hostHeartbeatTouchEvery = 15 * time.Second

// claimHostTouch reports whether a batch at now marks hostID seen (none in
// the last hostHeartbeatTouchEvery) and the claim it recorded.
func (s *HostTelemetryIngest) claimHostTouch(hostID string, now time.Time) (int64, bool) {
	n := now.UnixNano()
	for {
		v, loaded := s.hostTouch.LoadOrStore(hostID, n)
		if !loaded {
			return n, true
		}
		last := v.(int64)
		if n-last < int64(hostHeartbeatTouchEvery) {
			return 0, false
		}
		if s.hostTouch.CompareAndSwap(hostID, last, n) {
			return n, true
		}
	}
}

// PreparedHostTelemetry keeps the original bytes for retry identity while
// letting v2 receipt handling reuse the decoded fields.
type PreparedHostTelemetry struct {
	svc  *HostTelemetryIngest
	data HostTelemetryPayload
	body []byte
}

func (p *PreparedHostTelemetry) BatchID() string { return p.data.BatchID }

func (p *PreparedHostTelemetry) Ingest(ctx context.Context, projectID, agentID, hostID string) error {
	return p.svc.ingestWithBody(ctx, projectID, agentID, hostID, &p.data, p.body)
}

// Prepare decodes a host telemetry batch once and retains its exact bytes for
// idempotency checks in storage.
func (s *HostTelemetryIngest) Prepare(payloadJSON []byte) (*PreparedHostTelemetry, error) {
	var p HostTelemetryPayload
	if err := gojson.Unmarshal(payloadJSON, &p); err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	return &PreparedHostTelemetry{svc: s, data: p, body: payloadJSON}, nil
}

// IngestJSON stores eBPF telemetry received as raw JSON (the agent gRPC
// path). hostID may be empty when the agent is not host-scoped.
func (s *HostTelemetryIngest) IngestJSON(ctx context.Context, projectID, agentID, hostID string, payloadJSON []byte) error {
	prepared, err := s.Prepare(payloadJSON)
	if err != nil {
		return err
	}
	return prepared.Ingest(ctx, projectID, agentID, hostID)
}

// IngestDecoded stores a batch the HTTP route already decoded; the canonical
// JSON re-encoding is its identity for batch retries.
func (s *HostTelemetryIngest) IngestDecoded(ctx context.Context, projectID, agentID, hostID string, p *HostTelemetryPayload) error {
	body, _ := gojson.Marshal(p)
	return s.ingestWithBody(ctx, projectID, agentID, hostID, p, body)
}

// HostTelemetryPayload mirrors the agent's PushPayload.
type HostTelemetryPayload struct {
	BatchID               string               `json:"batch_id,omitempty"`
	TelemetryDelivery     json.RawMessage      `json:"telemetry_delivery,omitempty"`
	TelemetrySendFailures uint64               `json:"telemetry_send_failures,omitempty"`
	HostInfo              *AgentHostInfo       `json:"host_info,omitempty"`
	EBPFStatus            json.RawMessage      `json:"ebpf_status,omitempty"`
	TraceStatus           json.RawMessage      `json:"trace_status,omitempty"`
	Metrics               json.RawMessage      `json:"metrics,omitempty"`
	Events                []eventPayload       `json:"events,omitempty"`
	Connections           []connPayload        `json:"connections,omitempty"`
	Bandwidth             []bwPayload          `json:"bandwidth,omitempty"`
	TraceEvents           []TraceEventPayload  `json:"trace_events,omitempty"`
	TraceStats            json.RawMessage      `json:"trace_stats,omitempty"`
	Enforcement           []enforcementPayload `json:"enforcement,omitempty"`
	// RuleStats carries live BPF hit counts reported by the agent every 3s.
	RuleStats *domain.HostRuleStats `json:"rule_stats,omitempty"`
	// TraceForward: the forwarding filter state of an agent that handles
	// domain.TraceForwardFilterCommandID; absent from older
	// agents and on the HTTP push path.
	TraceForward *TraceForwardReport `json:"trace_forward,omitempty"`
}

// AgentHostInfo mirrors agentcore.HostInfo (shared/agentcore). Kept local so the
// control plane doesn't depend on the agent package.
type AgentHostInfo struct {
	Hostname     string  `json:"hostname"`
	OS           string  `json:"os"`
	OSVersion    string  `json:"os_version"`
	KernelName   string  `json:"kernel_name"`
	KernelRel    string  `json:"kernel_release"`
	Arch         string  `json:"arch"`
	CPUCount     int     `json:"cpu_count"`
	CPUModel     string  `json:"cpu_model,omitempty"`
	CPUMHz       float64 `json:"cpu_mhz,omitempty"`
	MemoryTotal  uint64  `json:"memory_total_bytes"`
	MemoryUsed   uint64  `json:"memory_used_bytes,omitempty"`
	MemoryFree   uint64  `json:"memory_free_bytes,omitempty"`
	LoadAvg1     float64 `json:"load_avg_1,omitempty"`
	LoadAvg5     float64 `json:"load_avg_5,omitempty"`
	LoadAvg15    float64 `json:"load_avg_15,omitempty"`
	UptimeSec    int64   `json:"uptime_seconds"`
	BootTime     int64   `json:"boot_time"`
	AgentVersion string  `json:"agent_version"`
	AgentKind    string  `json:"agent_kind"`
	Distro       string  `json:"distro,omitempty"`
	VirtType     string  `json:"virt_type,omitempty"`

	Timezone         string `json:"timezone,omitempty"`
	PrimaryIP        string `json:"primary_ip,omitempty"`
	PrimaryInterface string `json:"primary_interface,omitempty"`
	SELinuxMode      string `json:"selinux_mode,omitempty"`
	AppArmor         string `json:"apparmor,omitempty"`
	ContainerRuntime string `json:"container_runtime,omitempty"`
	DiskTotalBytes   uint64 `json:"disk_total_bytes,omitempty"`
	DiskFreeBytes    uint64 `json:"disk_free_bytes,omitempty"`

	// raw is the object as the agent sent it. agents.host_info stores it
	// unchanged: the fields above only feed the denormalised columns, and
	// re-encoding them dropped every key this mirror lacks: ssh_ports
	// (firewall lockout guard) and firewall_features (geo allow,
	// allowlist_ports), each telemetry push overwriting the heartbeat's copy.
	raw json.RawMessage
}

// UnmarshalJSON decodes the mirrored fields and keeps the original object.
func (h *AgentHostInfo) UnmarshalJSON(b []byte) error {
	type plain AgentHostInfo
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*h = AgentHostInfo(p)
	h.raw = append(json.RawMessage(nil), b...)
	return nil
}

// StoredJSON is the host_info object to persist: the agent's own bytes when
// decoded from JSON, else the mirrored fields.
func (h *AgentHostInfo) StoredJSON() []byte {
	if len(h.raw) > 0 {
		return h.raw
	}
	b, _ := json.Marshal(h)
	return b
}

// lastError keeps the most recent error of the sections of a batch, so a failing section does
// not stop the ones after it.
type lastError struct{ err error }

func (l *lastError) keep(err error) {
	if err != nil {
		l.err = err
	}
}

// ingestWithBody stores the decoded telemetry, using body for retry identity.
func (s *HostTelemetryIngest) ingestWithBody(ctx context.Context, projectID, agentID, hostID string, p *HostTelemetryPayload, body []byte) error {
	progress, release, err := s.Telemetry.BeginTelemetryBatch(ctx, projectID, agentID, p.BatchID, body)
	if err != nil {
		return err
	}
	defer release()
	var last lastError

	// When the agent connects via mTLS gRPC without a host key, hostID is
	// populated from the agents.host_id DB column by validateHello. But for
	// older code paths or race conditions where it's still empty, look it up
	// here so TouchHeartbeat always runs.
	if hostID == "" && agentID != "" {
		hostID = s.Telemetry.GetAgentHostID(ctx, agentID)
	}

	s.touchHostHeartbeat(ctx, projectID, hostID)
	if p.HostInfo != nil {
		s.storeHostInfo(ctx, projectID, agentID, hostID, p.HostInfo)
	}
	last.keep(s.storeStatus(ctx, projectID, agentID, p))
	last.keep(s.storeMetrics(ctx, projectID, agentID, p.Metrics))
	last.keep(s.storeFirewallEvents(ctx, agentID, p.Events, progress))
	last.keep(s.storeConnections(ctx, agentID, p.Connections))
	last.keep(s.storeBandwidth(ctx, agentID, p.Bandwidth))

	var rules traceRuleSet
	last.keep(s.storeTraceEvents(ctx, agentID, p, progress, &rules))
	s.syncForwardFilter(ctx, projectID, agentID, p, &rules)
	last.keep(s.storeTraceStats(ctx, projectID, agentID, p.TraceStats))
	last.keep(s.storeEnforcement(ctx, agentID, p.Enforcement, progress))

	if p.RuleStats != nil {
		s.updateRuleHitCounts(ctx, projectID, agentID, p.RuleStats)
	}
	return last.err
}

// touchHostHeartbeat keeps status=online in the UI. The first batch after a connect (or after a
// quiet spell) marks the host seen, so its card turns green at once even without an explicit
// host-key handshake; later batches at most every hostHeartbeatTouchEvery.
func (s *HostTelemetryIngest) touchHostHeartbeat(ctx context.Context, projectID, hostID string) {
	if hostID == "" {
		return
	}
	if at, ok := s.claimHostTouch(hostID, time.Now()); ok {
		if err := s.Hosts.TouchHeartbeat(ctx, projectID, hostID); err != nil {
			s.hostTouch.CompareAndDelete(hostID, at) // retry on the next batch
			log.Printf("[ingest] host heartbeat error: %v", err)
		}
	}
}

func (s *HostTelemetryIngest) storeHostInfo(ctx context.Context, projectID, agentID, hostID string, info *AgentHostInfo) {
	row := domain.AgentHostInfoRow{
		Raw:         info.StoredJSON(),
		Hostname:    info.Hostname,
		OS:          info.OS,
		OSVersion:   info.OSVersion,
		Kernel:      info.KernelRel,
		Arch:        info.Arch,
		CPUCount:    info.CPUCount,
		MemoryTotal: int64(info.MemoryTotal),
		VirtType:    info.VirtType,
		Version:     info.AgentVersion,
		Kind:        info.AgentKind,
		BootUnix:    info.BootTime,
	}
	if err := s.Telemetry.UpdateAgentHostInfo(ctx, projectID, agentID, row); err != nil {
		log.Printf("[ingest] host info update error: %v", err)
	}
	// Propagate to parent host row whenever host_id is known (covers both
	// HTTP host-key path and the gRPC mTLS path ingestWithBody resolves).
	if hostID != "" {
		if err := s.Hosts.UpdateHostInfo(ctx, projectID, hostID, row); err != nil {
			log.Printf("[ingest] host row host_info update error: %v", err)
		}
	}
}

func (s *HostTelemetryIngest) storeStatus(ctx context.Context, projectID, agentID string, p *HostTelemetryPayload) error {
	if len(p.EBPFStatus) == 0 && len(p.TraceStatus) == 0 {
		return nil
	}
	combined := make(map[string]json.RawMessage)
	if len(p.EBPFStatus) > 0 {
		combined["ebpf"] = withTelemetryDelivery(p.EBPFStatus, p.TelemetryDelivery, p.TelemetrySendFailures)
	}
	if len(p.TraceStatus) > 0 {
		combined["trace"] = withTelemetryDelivery(p.TraceStatus, p.TelemetryDelivery, p.TelemetrySendFailures)
	}
	b, _ := json.Marshal(combined)
	err := s.Telemetry.InsertStatus(ctx, projectID, agentID, b)
	if err != nil {
		log.Printf("[ingest] status insert error: %v", err)
	}

	// Auto-resync: if the agent reports fewer loaded policies than the
	// server has persisted, replay each persisted policy to the agent.
	// This recovers the in-memory PolicyEngine after an agent restart
	// (BPF objects are pinned and survive, but PolicyEngine is not).
	if len(p.TraceStatus) > 0 {
		s.maybeResyncPolicies(agentID, p.TraceStatus)
	}
	return err
}

func (s *HostTelemetryIngest) storeMetrics(ctx context.Context, projectID, agentID string, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var m metricsPayload
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil // an undecodable snapshot is skipped
	}
	err := s.Telemetry.InsertMetrics(ctx, projectID, agentID, metricsRow(&m))
	if err != nil {
		log.Printf("[ingest] metrics insert error: %v", err)
	}
	return err
}

func (s *HostTelemetryIngest) storeFirewallEvents(ctx context.Context, agentID string, events []eventPayload, progress *domain.TelemetryProgress) error {
	if len(events) == 0 || progress.Done("firewall") {
		return nil
	}
	rows := firewallEventRows(events)
	if err := s.Telemetry.InsertEvents(ctx, agentID, rows); err != nil {
		log.Printf("[ingest] events insert error (%d): %v", len(rows), err)
		return err
	}
	progress.Mark("firewall")
	return nil
}

func (s *HostTelemetryIngest) storeConnections(ctx context.Context, agentID string, conns []connPayload) error {
	if len(conns) == 0 {
		return nil
	}
	err := s.Telemetry.InsertConnections(ctx, agentID, connectionRows(conns))
	if err != nil {
		log.Printf("[ingest] connections insert error: %v", err)
	}
	return err
}

func (s *HostTelemetryIngest) storeBandwidth(ctx context.Context, agentID string, entries []bwPayload) error {
	if len(entries) == 0 {
		return nil
	}
	err := s.Telemetry.InsertBandwidth(ctx, agentID, bandwidthRows(entries))
	if err != nil {
		log.Printf("[ingest] bandwidth insert error: %v", err)
	}
	return err
}

// traceRuleSet is what trace handling needs of the agent's project and host: the ids and the
// detection rules, read on first use because many batches carry no trace events.
type traceRuleSet struct {
	projectID, hostID string
	rules             []domain.DetectionRule
	err               error
	loaded            bool
}

// load reads the detection rules once for the whole batch (30s cached).
func (r *traceRuleSet) load(ctx context.Context, s *HostTelemetryIngest, agentID string) {
	if r.loaded {
		return
	}
	r.loaded = true
	r.projectID = s.Telemetry.GetAgentProjectID(ctx, agentID)
	r.hostID = s.Telemetry.GetAgentHostID(ctx, agentID)
	if r.projectID != "" && r.hostID != "" {
		r.rules, r.err = s.Rules.ListRules(ctx, r.projectID, r.hostID)
	}
}

func (s *HostTelemetryIngest) storeTraceEvents(ctx context.Context, agentID string, p *HostTelemetryPayload, progress *domain.TelemetryProgress, rules *traceRuleSet) error {
	forwardHits := p.TraceForward != nil && len(p.TraceForward.RuleHits) > 0
	if len(p.TraceEvents) == 0 && !forwardHits {
		// An idle agent's status batch still closes the windows that ended.
		s.flushTraceRepeats(ctx, agentID)
		return nil
	}
	if progress.Done("trace") {
		return nil
	}
	rules.load(ctx, s, agentID)
	projectID := rules.projectID
	batch := classifyTraceBatch(p, agentID, projectID, NewTraceRuleEvaluator(rules.rules))

	// Rule hits and incidents above counted every event; the repeat cap
	// bounds only what is stored.
	repeat := s.repeatCap().begin(agentID, len(batch.rows) > 0)
	defer repeat.finish(false)
	stored := repeat.apply(batch.rows, batch.ruleIDs)
	if s.behindRefusal(agentID, p.BatchID, stored) {
		return errBehindRefusal
	}
	err := s.admitTrace(ctx, agentID, stored)
	repeat.finish(err == nil)
	s.noteAdmission(agentID, p.BatchID, stored, err != nil)
	if err != nil {
		log.Printf("[ingest] trace events admission failed")
		return err
	}
	// Upsert incidents for high/critical events (best-effort; never fail
	// telemetry storage on incident errors).
	s.Rules.IncrementHitCounts(ctx, projectID, batch.detectionHits)
	if projectID != "" {
		s.upsertIncidents(ctx, projectID, agentID, batch.incidents)
	}
	progress.Mark("trace")
	return nil
}

func (s *HostTelemetryIngest) upsertIncidents(ctx context.Context, projectID, agentID string, candidates map[string]*incidentCandidate) {
	for _, ag := range candidates {
		inc := domain.HostIncident{
			ProjectID: projectID, AgentID: agentID,
			TechniqueID: ag.technique, Tactic: ag.tactic, Comm: ag.comm,
			Severity: ag.severity, SeverityName: ag.sevName, SampleDesc: ag.sample,
		}
		if err := s.Incidents.Upsert(ctx, inc, ag.count); err != nil {
			log.Printf("[ingest] incident upsert error (tech=%s comm=%s): %v", ag.technique, ag.comm, err)
		}
	}
}

// syncForwardFilter tells the agent which trace events to forward, from the rules of its host.
func (s *HostTelemetryIngest) syncForwardFilter(ctx context.Context, projectID, agentID string, p *HostTelemetryPayload, rules *traceRuleSet) {
	if p.TraceForward == nil || s.ForwardFilters == nil {
		return
	}
	rules.load(ctx, s, agentID)
	if rules.err == nil { // never a filter built from a failed read
		s.syncTraceForwardFilter(projectID, agentID, rules.projectID, rules.hostID, rules.rules, p.TraceForward.Digest)
	}
}

func (s *HostTelemetryIngest) storeTraceStats(ctx context.Context, projectID, agentID string, stats json.RawMessage) error {
	if len(stats) == 0 {
		return nil
	}
	err := s.Telemetry.InsertTraceStats(ctx, projectID, agentID, stats)
	if err != nil {
		log.Printf("[ingest] trace stats insert error: %v", err)
	}
	return err
}

func (s *HostTelemetryIngest) storeEnforcement(ctx context.Context, agentID string, entries []enforcementPayload, progress *domain.TelemetryProgress) error {
	if len(entries) == 0 || progress.Done("enforcement") {
		return nil
	}
	rows, hitIncr := enforcementRows(entries)
	if err := s.admitEnforcement(ctx, agentID, rows); err != nil {
		log.Printf("[ingest] enforcement admission failed")
		return err
	}
	// Persist hit counts into ebpf_trace_policies so the UI shows live totals.
	// Policy IDs are agent-assigned and can change across restarts, so we try
	// to match by policy_id first and fall back to name-based matching which
	// also resyncs the policy_id column for future lookups.
	for pid, hit := range hitIncr {
		if err := s.Telemetry.IncrementTracePolicyHitCount(ctx, agentID, pid, hit.name, hit.delta); err != nil {
			log.Printf("[ingest] trace policy hit count increment error: %v", err)
		}
	}
	progress.Mark("enforcement")
	return nil
}

// updateRuleHitCounts merges live BPF hit counts from the agent into the
// persisted desired state so the UI can display them. It only updates the DB;
// it does NOT push a new state bundle to the agent (hit counts don't need to
// round-trip through the agent; the BPF pre-Lookup in Add* functions ensures
// the live counter is preserved across desired-state syncs).
func (s *HostTelemetryIngest) updateRuleHitCounts(ctx context.Context, projectID, agentID string, stats *domain.HostRuleStats) {
	// The firewall desired state is merged by its owner; an unreadable or
	// unencodable state stops here, as it always has.
	if s.FirewallHits == nil {
		return
	}
	if err := s.FirewallHits.MergeFirewallRuleHits(ctx, projectID, agentID, stats); err != nil {
		return
	}

	// Update trace policy hit counts separately (stored in ebpf_trace_policies table).
	// This runs independently of whether the EBPF desired state changed.
	if len(stats.TracePolicies) > 0 {
		hitMap := make(map[uint32]uint64, len(stats.TracePolicies))
		for _, tp := range stats.TracePolicies {
			if tp.HitCount > 0 {
				hitMap[tp.PolicyID] = tp.HitCount
			}
		}
		if len(hitMap) > 0 {
			if err := s.Telemetry.UpdateTracePolicyHitCounts(ctx, agentID, hitMap); err != nil {
				log.Printf("[ingest] trace policy hit count update error: %v", err)
			}
		}
	}
}

// metricsPayload accepts the JSON shape emitted by the agent. The agent
// computes PPS/BPS/DropRate as float64 derivatives; we accept float here
// and round to int when writing into bigint columns. Using int64 here would
// cause json.Unmarshal to fail whenever the agent sends a fractional rate,
// silently dropping every subsequent metrics snapshot.
type metricsPayload struct {
	RxPackets           int64   `json:"rx_packets"`
	RxBytes             int64   `json:"rx_bytes"`
	TxPackets           int64   `json:"tx_packets"`
	TxBytes             int64   `json:"tx_bytes"`
	DroppedPackets      int64   `json:"dropped_packets"`
	DroppedBytes        int64   `json:"dropped_bytes"`
	WouldDropPackets    int64   `json:"would_drop_packets"`
	WouldDropBytes      int64   `json:"would_drop_bytes"`
	StateTableFull      int64   `json:"state_table_full"`
	PacketParseFailures int64   `json:"packet_parse_failures"`
	RatelimitedPackets  int64   `json:"ratelimited_packets"`
	SynfloodDrops       int64   `json:"synflood_drops"`
	BlocklistDrops      int64   `json:"blocklist_drops"`
	AllowlistPasses     int64   `json:"allowlist_passes"`
	GeoblockDrops       int64   `json:"geoblock_drops"`
	ConntrackEntries    int     `json:"conntrack_entries"`
	PortScanDrops       int64   `json:"port_scan_drops"`
	PortPolicyDrops     int64   `json:"port_policy_drops"`
	EgressIPDrops       int64   `json:"egress_ip_drops"`
	PPS                 float64 `json:"pps"`
	BPS                 float64 `json:"bps"`
	DropRatePct         float32 `json:"drop_rate_pct"`
}

type eventPayload struct {
	Timestamp string `json:"timestamp"`
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	SrcPort   int    `json:"src_port"`
	DstPort   int    `json:"dst_port"`
	Proto     string `json:"proto"`
	Action    string `json:"action"`
	Reason    string `json:"reason"`
	TCPFlags  string `json:"tcp_flags"`
	ICMPType  *uint8 `json:"icmp_type"`
	PktLen    int    `json:"pkt_len"`
	RuleID    int    `json:"rule_id"`
}

type connPayload struct {
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	SrcPort   int    `json:"src_port"`
	DstPort   int    `json:"dst_port"`
	Proto     string `json:"proto"`
	State     string `json:"state"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Packets   int64  `json:"packets"`
	Bytes     int64  `json:"bytes"`
}

type bwPayload struct {
	IP             string `json:"ip"`
	IngressBytes   int64  `json:"ingress_bytes"`
	EgressBytes    int64  `json:"egress_bytes"`
	IngressPackets int64  `json:"ingress_packets"`
	EgressPackets  int64  `json:"egress_packets"`
	IngressBPS     int64  `json:"ingress_bps"`
	EgressBPS      int64  `json:"egress_bps"`
}

// applyCorrelation escalates an event that completed correlation chains to
// CRITICAL, names the chains in its description and records the first
// chain's MITRE attribution for the incident it opens.
func applyCorrelation(t *TraceEventPayload, completed []*CorrelationRule) {
	if t.Severity < 4 {
		t.Severity = 4
		t.SeverityName = "critical"
	}
	labels := make([]string, len(completed))
	for i, r := range completed {
		labels[i] = r.Label()
		if technique, _ := t.Correlation(); technique == "" && r.Technique != "" {
			t.SetCorrelation(r.Technique, r.Tactic)
		}
	}
	t.Description += " [correlation:" + strings.Join(labels, ",") + "]"
}

// incidentMITRE is the technique/tactic an event's incident groups under: a
// completed chain's attribution, else the event type's mapping.
func incidentMITRE(t *TraceEventPayload) (technique, tactic string) {
	if technique, tactic := t.Correlation(); technique != "" {
		return technique, tactic
	}
	return mitreForEvent(t.EventName)
}

type enforcementPayload struct {
	Timestamp     string          `json:"timestamp"`
	PolicyID      int             `json:"policy_id"`
	PolicyName    string          `json:"policy_name"`
	Action        string          `json:"action"`
	Success       bool            `json:"success"`
	Mode          string          `json:"mode"`
	FailureReason string          `json:"failure_reason"`
	Event         json.RawMessage `json:"event"`

	// MITRE ATT&CK attribution (optional, older agents don't send these).
	// The manager stamps these onto each enforcement record at match time so
	// that downstream SIEM/XDR tools can filter by technique without needing
	// to join against the in-agent policy store.
	MITRETechniqueID   string          `json:"mitre_technique_id,omitempty"`
	MITRETechniqueName string          `json:"mitre_technique_name,omitempty"`
	MITRETactic        string          `json:"mitre_tactic,omitempty"`
	Severity           string          `json:"severity,omitempty"`
	Tags               json.RawMessage `json:"tags,omitempty"`
}

// maybeResyncPolicies pushes every persisted Runtime Security policy back to
// the agent when the agent reports a smaller loaded count than the server
// has on record. Triggered on every heartbeat that carries a trace_status
// snapshot, so the recovery happens within one push interval (~1s) of an
// agent restart.
//
// The replay is best-effort and runs in a background goroutine so the
// ingest path never blocks on the agent's local API.
func (s *HostTelemetryIngest) maybeResyncPolicies(agentID string, traceStatus json.RawMessage) {
	var ts struct {
		PoliciesTotal int `json:"policies_total"`
	}
	if err := json.Unmarshal(traceStatus, &ts); err != nil {
		return
	}

	if _, busy := resyncInFlight.LoadOrStore(agentID, struct{}{}); busy {
		return
	}
	go func() {
		defer resyncInFlight.Delete(agentID)
		s.resyncPolicies(agentID, ts.PoliciesTotal)
	}()
}

func (s *HostTelemetryIngest) resyncPolicies(agentID string, agentLoaded int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stored, err := s.Telemetry.CountTracePolicies(ctx, agentID)
	if err != nil {
		log.Printf("[trace policy resync] count failed: %v", err)
		return
	}
	// Resync when agent has fewer policies than DB (covers both restart=0
	// and the case where new policies were added while agent was connected).
	if stored == 0 || agentLoaded >= stored {
		return
	}

	// Resolve project_id for this agent (needed by PushTracePoliciesViaGRPC).
	agent, aerr := s.Telemetry.GetAgentByID(ctx, agentID)
	if aerr != nil || agent == nil {
		log.Printf("[trace policy resync] agent lookup failed: %v", aerr)
		return
	}

	// Use gRPC bundle push: no HTTP callback needed.
	if s.Policies != nil {
		log.Printf("[trace policy resync] pushing %d policies to agent=%s via gRPC", stored-agentLoaded, agentID)
		s.Policies.PushTracePoliciesViaGRPC(agentID, agent.ProjectID)
		return
	}

	log.Printf("[trace policy resync] no gRPC server available for agent=%s", agentID)
}

// Delivery snapshots describe the agent memory queue, never a database commit.
func withTelemetryDelivery(status, delivery json.RawMessage, sendFailures uint64) json.RawMessage {
	if len(delivery) == 0 {
		return status
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(status, &fields) != nil || fields == nil {
		return status
	}
	fields["telemetry_delivery"] = delivery
	fields["telemetry_send_failures"], _ = json.Marshal(sendFailures)
	out, err := json.Marshal(fields)
	if err != nil {
		return status
	}
	return out
}

func (s *HostTelemetryIngest) admitTrace(ctx context.Context, agentID string, rows []domain.TraceEventRow) error {
	if s.traceAdmission != nil {
		return s.traceAdmission(ctx, agentID, rows)
	}
	return s.Telemetry.InsertTraceEvents(ctx, agentID, rows)
}

// flushTraceRepeats stores the summaries of windows that ended for an agent
// whose batch carries no trace events. A failed store is retried by the next
// batch and never fails this one.
func (s *HostTelemetryIngest) flushTraceRepeats(ctx context.Context, agentID string) {
	repeat := s.repeatCap().begin(agentID, false)
	defer repeat.finish(false)
	rows := repeat.apply(nil, nil)
	var err error
	if len(rows) > 0 {
		err = s.admitTrace(ctx, agentID, rows)
	}
	repeat.finish(err == nil)
	if err != nil {
		log.Printf("[ingest] trace repeat summary admission failed")
	}
}

func (s *HostTelemetryIngest) admitEnforcement(ctx context.Context, agentID string, rows []domain.EnforcementLogRow) error {
	if s.enforcementAdmission != nil {
		return s.enforcementAdmission(ctx, agentID, rows)
	}
	return s.Telemetry.InsertEnforcementLog(ctx, agentID, rows)
}
