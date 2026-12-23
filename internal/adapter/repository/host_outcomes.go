package repository

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// recentOutcome is how old an event may be for its outcome update to join the shared statement: the
// compression policy, which takes chunks older than a day, has not reached such an event.
const recentOutcome = 23 * time.Hour

// maxOldOutcomesPerAgent bounds the older events one agent can have updated per batch. Each is a
// statement of its own that may decompress part of a chunk, and every tenant waits for this writer.
const maxOldOutcomesPerAgent = 4

// Each takes one array per column, the last numbering the rows so that it can say which found an
// event, then the oldest event time it may touch, which keeps it out of compressed chunks.
const (
	outcomesByID = `UPDATE host_security_events e
		SET signal_outcome = v.signal_outcome, signal_error = v.signal_error, activity_outcome = v.activity_outcome
		FROM unnest($1::text[], $2::text[], $3::timestamptz[], $4::timestamptz[], $5::text[], $6::int[], $7::text[], $8::int[])
			AS v(agent_id, event_id, from_time, to_time, signal_outcome, signal_error, activity_outcome, n)
		WHERE e.agent_id = v.agent_id AND e.event_id = v.event_id AND e.event_id <> ''
			AND e.event_time BETWEEN v.from_time AND v.to_time AND e.event_time >= $9
		RETURNING v.n`
	// Events without an event_id, from agents that send none.
	outcomesByProcess = `UPDATE host_security_events e
		SET signal_outcome = v.signal_outcome, signal_error = v.signal_error, activity_outcome = v.activity_outcome
		FROM unnest($1::text[], $2::timestamptz[], $3::int[], $4::int[], $5::int[], $6::text[], $7::text[], $8::int[], $9::text[], $10::int[])
			AS v(agent_id, event_time, pid, tid, event_type, process_start_ns, signal_outcome, signal_error, activity_outcome, n)
		WHERE e.agent_id = v.agent_id AND e.event_time = v.event_time AND e.pid = v.pid AND e.tid = v.tid
			AND e.event_type = v.event_type AND e.process_start_ns = v.process_start_ns AND e.event_id = ''
			AND e.event_time >= $11
		RETURNING v.n`
)

// eventKey is how an outcome update finds its event.
type eventKey struct {
	agentID, eventID, processStartNS string
	micros                           int64
	pid, tid, eventType              int
}

// writeOutcomes stores the outcome updates of a batch, the last one of each event winning, and counts
// each update that reached no event against its agent. down: the database did not answer the copy,
// and asking it again would only spend a second timeout.
func (s *HostEventStore) writeOutcomes(batch []secWriteEntry, down bool) {
	var keys []eventKey
	latest := map[eventKey]TraceEventRow{}
	updates := map[eventKey]int{}
	for _, entry := range batch {
		e := entry.e
		if !e.OutcomeUpdate {
			continue
		}
		if down || e.EventTime.IsZero() || (e.EventID == "" && e.ProcessStartNS == "") {
			s.writeFailed(entry.agentID)
			continue
		}
		k := eventKey{agentID: entry.agentID, eventID: e.EventID, micros: e.EventTime.UnixMicro()}
		if e.EventID == "" {
			k.pid, k.tid, k.eventType, k.processStartNS = e.PID, e.TID, e.EventType, e.ProcessStartNS
		}
		if updates[k] == 0 {
			keys = append(keys, k)
		}
		latest[k], updates[k] = e, updates[k]+1
	}
	if len(keys) == 0 {
		return
	}

	now := time.Now()
	since := now.Add(-recentOutcome)
	var byID, byProcess [][]any
	var old []int
	oldOfAgent := map[string]int{}
	for n, k := range keys {
		e := latest[k]
		signal, activity := traceOutcome(e.SignalOutcome), traceOutcome(e.ActivityOutcome)
		from := e.EventTime
		// An event dated far ahead of this server was stored under its receive time.
		if k.eventID != "" && from.After(now) {
			from = now.Add(-time.Hour)
		}
		switch {
		case from.Before(since):
			if oldOfAgent[k.agentID] < maxOldOutcomesPerAgent {
				oldOfAgent[k.agentID]++
				old = append(old, n)
			}
		case k.eventID != "":
			byID = append(byID, []any{k.agentID, k.eventID, from, e.EventTime, signal, e.SignalError, activity, n})
		default:
			byProcess = append(byProcess, []any{k.agentID, e.EventTime, e.PID, e.TID, e.EventType, e.ProcessStartNS, signal, e.SignalError, activity, n})
		}
	}

	// A context of their own: the copy may have spent its time on a refused agent's rows.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found := make([]bool, len(keys))
	s.runOutcomes(ctx, outcomesByID, byID, since, found)
	s.runOutcomes(ctx, outcomesByProcess, byProcess, since, found)
	for _, n := range old {
		found[n] = s.writeOldOutcome(ctx, keys[n].agentID, latest[keys[n]])
	}
	for n, k := range keys {
		if !found[n] {
			for range updates[k] {
				s.writeFailed(k.agentID)
			}
		}
	}
}

// runOutcomes runs one of the shared statements over rows (agent id first) and marks in found the
// events it updated. A value PostgreSQL refuses costs only its agent's updates.
func (s *HostEventStore) runOutcomes(ctx context.Context, sql string, rows [][]any, since time.Time, found []bool) {
	_, _ = writeIsolated(rows, func(part [][]any) error {
		// A generic plan cannot tell which chunks since rules out and would decompress all of them.
		args := []any{pgx.QueryExecModeCacheDescribe}
		for c := range part[0] {
			column := make([]any, len(part))
			for r := range part {
				column[r] = part[r][c]
			}
			args = append(args, column)
		}
		res, err := s.pool.Query(ctx, sql, append(args, since)...)
		if err != nil {
			return err
		}
		updated, err := pgx.CollectRows(res, pgx.RowTo[int])
		if err != nil {
			return err
		}
		for _, n := range updated {
			found[n] = true
		}
		return nil
	})
}

// writeOldOutcome updates one event that the shared statements leave out, and says whether it found
// it. Its constants let the compressed chunk decompress only what may hold the event.
func (s *HostEventStore) writeOldOutcome(ctx context.Context, agentID string, e TraceEventRow) bool {
	signal, activity := traceOutcome(e.SignalOutcome), traceOutcome(e.ActivityOutcome)
	if e.EventID != "" {
		tag, err := s.pool.Exec(ctx, `UPDATE host_security_events SET signal_outcome=$1,signal_error=$2,activity_outcome=$3 WHERE agent_id=$4 AND event_id=$5 AND event_time=$6`,
			pgx.QueryExecModeCacheDescribe, signal, e.SignalError, activity, agentID, e.EventID, e.EventTime)
		return err == nil && tag.RowsAffected() > 0
	}
	tag, err := s.pool.Exec(ctx, `UPDATE host_security_events SET signal_outcome=$1,signal_error=$2,activity_outcome=$3 WHERE agent_id=$4 AND event_time=$5 AND pid=$6 AND tid=$7 AND event_type=$8 AND process_start_ns=$9 AND event_id=''`,
		pgx.QueryExecModeCacheDescribe, signal, e.SignalError, activity, agentID, e.EventTime, e.PID, e.TID, e.EventType, e.ProcessStartNS)
	return err == nil && tag.RowsAffected() > 0
}
