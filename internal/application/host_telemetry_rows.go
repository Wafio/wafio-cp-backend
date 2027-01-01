package application

import (
	"strings"
	"time"

	gojson "github.com/goccy/go-json"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

func metricsRow(m *metricsPayload) *domain.EBPFMetricsRow {
	return &domain.EBPFMetricsRow{
		RxPackets:           m.RxPackets,
		RxBytes:             m.RxBytes,
		TxPackets:           m.TxPackets,
		TxBytes:             m.TxBytes,
		DroppedPackets:      m.DroppedPackets,
		DroppedBytes:        m.DroppedBytes,
		WouldDropPackets:    m.WouldDropPackets,
		WouldDropBytes:      m.WouldDropBytes,
		StateTableFull:      m.StateTableFull,
		PacketParseFailures: m.PacketParseFailures,
		RatelimitedPackets:  m.RatelimitedPackets,
		SynfloodDrops:       m.SynfloodDrops,
		BlocklistDrops:      m.BlocklistDrops,
		AllowlistPasses:     m.AllowlistPasses,
		GeoblockDrops:       m.GeoblockDrops,
		ConntrackEntries:    m.ConntrackEntries,
		PortScanDrops:       m.PortScanDrops,
		PortPolicyDrops:     m.PortPolicyDrops,
		EgressIPDrops:       m.EgressIPDrops,
		PPS:                 int64(m.PPS + 0.5),
		BPS:                 int64(m.BPS + 0.5),
		DropRatePct:         m.DropRatePct,
	}
}

func firewallEventRows(events []eventPayload) []domain.EBPFEventRow {
	var rows []domain.EBPFEventRow
	for i := range events {
		e := &events[i]
		ts, _ := time.Parse(time.RFC3339Nano, e.Timestamp)
		rows = append(rows, domain.EBPFEventRow{
			SrcIP:     e.SrcIP,
			DstIP:     e.DstIP,
			SrcPort:   e.SrcPort,
			DstPort:   e.DstPort,
			Proto:     e.Proto,
			Action:    e.Action,
			Reason:    e.Reason,
			TCPFlags:  e.TCPFlags,
			ICMPType:  e.ICMPType,
			PktLen:    e.PktLen,
			RuleID:    e.RuleID,
			EventTime: ts,
		})
	}
	return rows
}

func connectionRows(conns []connPayload) []domain.EBPFConnectionRow {
	var rows []domain.EBPFConnectionRow
	for i := range conns {
		c := &conns[i]
		fs, _ := time.Parse(time.RFC3339Nano, c.FirstSeen)
		ls, _ := time.Parse(time.RFC3339Nano, c.LastSeen)
		rows = append(rows, domain.EBPFConnectionRow{
			SrcIP:     c.SrcIP,
			DstIP:     c.DstIP,
			SrcPort:   c.SrcPort,
			DstPort:   c.DstPort,
			Proto:     c.Proto,
			State:     c.State,
			FirstSeen: fs,
			LastSeen:  ls,
			Packets:   c.Packets,
			Bytes:     c.Bytes,
		})
	}
	return rows
}

func bandwidthRows(entries []bwPayload) []domain.EBPFBandwidthRow {
	var rows []domain.EBPFBandwidthRow
	for i := range entries {
		b := &entries[i]
		rows = append(rows, domain.EBPFBandwidthRow{
			IP:             b.IP,
			IngressBytes:   b.IngressBytes,
			EgressBytes:    b.EgressBytes,
			IngressPackets: b.IngressPackets,
			EgressPackets:  b.EgressPackets,
			IngressBPS:     b.IngressBPS,
			EgressBPS:      b.EgressBPS,
		})
	}
	return rows
}

// maxEventAhead is how far ahead of this server an event time may lie. Each day of event time is its
// own chunk, so an agent's clock does not get to pick the day.
const maxEventAhead = 24 * time.Hour

// storedTime is the event time a row is stored under: the receive time when the agent's did not
// parse (the zero time) or lies more than maxEventAhead ahead, so a wrong clock keeps its events.
func storedTime(event, received time.Time) time.Time {
	if event.IsZero() || event.Sub(received) > maxEventAhead {
		return received
	}
	return event
}

// appendTraceRow adds the stored form of t, with its time ts, to rows.
func appendTraceRow(rows []domain.TraceEventRow, t *TraceEventPayload, ts time.Time) []domain.TraceEventRow {
	return append(rows, domain.TraceEventRow{
		PID:          t.PID,
		TID:          t.TID,
		PPID:         t.PPID,
		UID:          t.UID,
		GID:          t.GID,
		EventType:    t.EventType,
		EventName:    t.EventName,
		Category:     t.Category,
		Severity:     t.Severity,
		SeverityName: t.SeverityName,
		Comm:         t.Comm,
		Filename:     t.Filename,
		Args:         t.Args,
		Flags:        t.Flags,
		RetVal:       t.RetVal,
		Detail:       t.Detail,
		Port:         t.Port,
		AddrFamily:   t.AddrFamily,
		Addr:         t.Addr,
		Description:  t.Description,
		Action:       t.Action,
		ActionName:   t.ActionName,
		EventID:      t.EventID, OutcomeUpdate: t.OutcomeUpdate, SignalOutcome: t.SignalOutcome, SignalError: t.SignalError, ActivityOutcome: t.ActivityOutcome, ProcessStartNS: t.ProcessStartNS,
		PolicyID:        t.PolicyID,
		EventTime:       ts,
		ParentComm:      t.ParentComm,
		GrandparentComm: t.GrandparentComm,
		ExePath:         t.ExePath,
		ExeOnHost:       t.ExeOnHost,
		ContainerID:     t.ContainerID,
		ContainerImage:  t.ContainerImage,
		ContainerName:   t.ContainerName,
		IsContainer:     t.IsContainer,
		IsPrivileged:    t.IsPrivileged,
		K8sPod:          t.K8sPod,
		K8sNamespace:    t.K8sNamespace,
	})
}

// policyHit is the number of enforcement entries of one policy in a batch.
type policyHit struct {
	name  string
	delta int64
}

// enforcementRows converts a batch of enforcement entries and counts the hits of each policy.
// A deferred outcome completes an earlier entry and a policy id of 0 names no stored policy:
// neither counts.
func enforcementRows(entries []enforcementPayload) ([]domain.EnforcementLogRow, map[int]*policyHit) {
	var rows []domain.EnforcementLogRow
	hitIncr := make(map[int]*policyHit)
	for i := range entries {
		e := &entries[i]
		ts, _ := time.Parse(time.RFC3339Nano, e.Timestamp)
		ts = storedTime(ts, time.Now())
		evtData, _ := gojson.Marshal(e.Event)
		mode := e.Mode
		if mode == "" {
			mode = "userspace"
		}
		rows = append(rows, domain.EnforcementLogRow{
			PolicyID:      e.PolicyID,
			PolicyName:    e.PolicyName,
			Action:        e.Action,
			Success:       e.Success,
			Mode:          mode,
			FailureReason: e.FailureReason,
			EventData:     evtData,
			EventTime:     ts,
			// MITRE denormalization: empty strings are fine, the
			// repo stores them and the UI treats empty as "n/a".
			MITRETechniqueID:   e.MITRETechniqueID,
			MITRETechniqueName: e.MITRETechniqueName,
			MITRETactic:        e.MITRETactic,
			Severity:           e.Severity,
			Tags:               e.Tags,
		})
		if e.PolicyID > 0 && e.Mode != "deferred_outcome" {
			if h := hitIncr[e.PolicyID]; h == nil {
				hitIncr[e.PolicyID] = &policyHit{name: e.PolicyName, delta: 1}
			} else {
				h.delta++
			}
		}
	}
	return rows, hitIncr
}

// incidentCandidate aggregates the high and critical events of one batch that share a
// technique and a process name.
type incidentCandidate struct {
	technique, tactic, comm, sevName, sample string
	severity                                 int
	count                                    int64
	exePath                                  string
	exeOnHost                                bool
}

// traceBatch is what one batch of trace events yields before the repeat cap: the rows to store
// (ruleIDs[i] is the detection rule that matched rows[i]), the hits of each detection rule and
// the incident candidates, keyed by "technique\x00comm".
type traceBatch struct {
	rows          []domain.TraceEventRow
	ruleIDs       []string
	detectionHits map[string]int
	incidents     map[string]*incidentCandidate
	judged        []judgedEvent // for the checks and lists of what services do
}

// judgedEvent is an event of a batch that names its unit: its index in the payload, and that of its row,
// -1 when the noise filter drops it.
type judgedEvent struct{ event, row int }

// classifyTraceBatch runs the trace events of p through the detection rules, the correlation
// chains and the noise filter.
//
// Filter noise: always keep process and security events (they are
// infrequent and diagnostically important). For file/network events,
// only keep severity >= medium (2) or enforced (action != 0).
// info=0, low=1, medium=2, high=3, critical=4; action monitor=0.
//
// An event that names its unit is also judged by what its service does (behaviour.go), stored or not.
// Of those the noise filter drops, the agent sends the ones it marks first_seen.
//
// A host agent with a forwarding filter does not send the
// events this loop would discard with no effect, and reports the rule
// hits they carried (p.TraceForward). Any new use of an event in this
// loop before storeTraceEvent, or a change to what decides it, must be
// reflected in TraceForwardFilter.decide with a TraceForwardRevision
// bump.
func classifyTraceBatch(p *HostTelemetryPayload, agentID, projectID string, evaluator *TraceRuleEvaluator) traceBatch {
	b := traceBatch{
		detectionHits: map[string]int{},
		incidents:     map[string]*incidentCandidate{},
	}
	// Hits of the events the agent's filter dropped.
	for id, n := range forwardedRuleHits(p.TraceForward, evaluator) {
		b.detectionHits[id] += n
	}
	for i := range p.TraceEvents {
		t := &p.TraceEvents[i]
		// Only the control plane names a chain. The agent's text holds names a program chose.
		t.Description = strings.ReplaceAll(t.Description, domain.CorrelationMark, " [correlation ")
		preRuleSeverity := t.Severity
		matched := ""
		if !t.OutcomeUpdate {
			// Phases 0-2: paths, lineage context, detection rules.
			suppressed, matchedID, pre := ClassifyTraceEvent(t, evaluator)
			preRuleSeverity = pre
			matched = matchedID
			if matchedID != "" {
				b.detectionHits[matchedID]++
			}
			if suppressed {
				continue // event suppressed by rule
			}
			escalateCompletedChains(t, agentID, projectID)
		}
		keep := storeTraceEvent(t, preRuleSeverity)
		if t.Unit != "" && !t.OutcomeUpdate {
			j := judgedEvent{event: i, row: -1}
			if keep {
				j.row = len(b.rows)
			}
			b.judged = append(b.judged, j)
		}
		if !keep {
			continue // drop info/low file/network noise
		}
		ts, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
		if !t.OutcomeUpdate {
			ts = storedTime(ts, time.Now()) // an update keeps the agent's time: it finds the stored row
		}
		b.rows = appendTraceRow(b.rows, t, ts)
		b.ruleIDs = append(b.ruleIDs, matched)
		if t.Severity >= 3 && !t.OutcomeUpdate { // only initial event creates incident
			b.addIncident(t)
		}
	}
	return b
}

// escalateCompletedChains applies multi-stage temporal correlation: a completed attack chain
// escalates the event to CRITICAL so the incident surfaces as an active compromise.
func escalateCompletedChains(t *TraceEventPayload, agentID, projectID string) {
	tsC, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
	ev := toCorrelationEvent(t, tsC)
	ev.Host = agentID
	// Result 0 is also an open reported before its result is known: it counts.
	refused := t.EventName == "openat" && t.RetVal < 0
	if completed := Correlations().EvaluateRules(projectID, ev, refused); len(completed) > 0 {
		applyCorrelation(t, completed)
	}
}

func (b *traceBatch) addIncident(t *TraceEventPayload) {
	tech, tac := incidentMITRE(t)
	// The kernel's mark of a deleted file does not make it another program.
	key := tech + "\x00" + t.Comm + "\x00" + strings.TrimSuffix(t.ExePath, " (deleted)")
	ag := b.incidents[key]
	if ag == nil {
		ag = &incidentCandidate{technique: tech, tactic: tac, comm: t.Comm,
			severity: t.Severity, sevName: t.SeverityName, sample: t.Description,
			exePath: t.ExePath, exeOnHost: t.ExeOnHost}
		b.incidents[key] = ag
	}
	ag.count++
	// At the same severity, the first event that names a completed chain takes the sample.
	namesChain := strings.Contains(t.Description, domain.CorrelationMark) && !strings.Contains(ag.sample, domain.CorrelationMark)
	if t.Severity > ag.severity || (t.Severity == ag.severity && namesChain) {
		ag.severity = t.Severity
		ag.sevName = t.SeverityName
		ag.sample = t.Description
		ag.exePath, ag.exeOnHost = t.ExePath, t.ExeOnHost
	}
}
