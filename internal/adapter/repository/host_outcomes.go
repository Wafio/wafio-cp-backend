package repository

import (
	"context"
	"errors"
	"log"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	// outcomeBudget is the time the outcome updates of one agent and day may take, retries included.
	outcomeBudget = 10 * time.Second
	// outcomeSpan bounds the event times one statement changes: a compressed chunk decompresses all of
	// the agent's rows between them.
	outcomeSpan = time.Minute
)

// Outcome updates take two statements, both naming the agent and the time range as constants so that a
// compressed chunk decompresses only that agent's rows of that time. The first finds at most ten
// stored rows for each update, one array per column, the last numbering the updates. The second
// changes those rows by primary key: joined in one statement, stale table statistics made PostgreSQL
// repeat the search for every row of the range.
const (
	findOutcomeByID = `SELECT v.n, r.id, r.event_time
		FROM unnest($4::text[], $5::timestamptz[], $6::timestamptz[], $7::int[]) AS v(event_id, from_time, to_time, n)
		CROSS JOIN LATERAL (SELECT id, event_time FROM host_security_events
			WHERE agent_id = $1 AND event_time BETWEEN $2 AND $3 AND event_id = v.event_id AND event_id <> ''
				AND event_time BETWEEN v.from_time AND v.to_time
			LIMIT 10) r`
	// Events without an event_id, from agents that send none.
	findOutcomeByProcess = `SELECT v.n, r.id, r.event_time
		FROM unnest($4::timestamptz[], $5::int[], $6::int[], $7::int[], $8::text[], $9::int[])
			AS v(event_time, pid, tid, event_type, process_start_ns, n)
		CROSS JOIN LATERAL (SELECT id, event_time FROM host_security_events
			WHERE agent_id = $1 AND event_time BETWEEN $2 AND $3 AND event_time = v.event_time AND pid = v.pid
				AND tid = v.tid AND event_type = v.event_type AND process_start_ns = v.process_start_ns AND event_id = ''
			LIMIT 10) r`
	setOutcomesByKey = `UPDATE host_security_events e
		SET signal_outcome = v.signal_outcome, signal_error = v.signal_error, activity_outcome = v.activity_outcome
		FROM unnest($4::bigint[], $5::timestamptz[], $6::text[], $7::int[], $8::text[], $9::int[])
			AS v(id, event_time, signal_outcome, signal_error, activity_outcome, n)
		WHERE e.agent_id = $1 AND e.event_time BETWEEN $2 AND $3 AND e.id = ANY($4) AND e.id = v.id AND e.event_time = v.event_time
		RETURNING v.n`
)

// eventKey is how an outcome update finds its event.
type eventKey struct {
	agentID, eventID, processStartNS string
	micros                           int64
	pid, tid, eventType              int
}

// outcomeGroup is the updates written together.
type outcomeGroup struct {
	agentID string
	day     int64
	byID    bool
}

type outcomeRow struct {
	n        int
	from, to time.Time // the event is stored between them
	find     []any     // one value per array of the statement that finds it
	set      []any     // signal outcome, signal error, activity outcome
}

// queueOutcomes hands the outcome updates of a written batch to their writer, only now that their
// events are committed. It never waits: an update the queue has no room for is counted as failed.
// down: the database did not answer the copy, and asking it again would only spend another timeout.
func (s *HostEventStore) queueOutcomes(batch []secWriteEntry, down bool) {
	dropped := 0
	for _, entry := range batch {
		if !entry.e.OutcomeUpdate {
			continue
		}
		if !down {
			owner, _ := s.owners.Load(entry.agentID)
			account, _ := owner.(string)
			// The only sender, so a row the queue has room for does not wait.
			if s.outShare.take(account, entry.agentID, 1, cap(s.outCh)-len(s.outCh)) {
				s.outCh <- entry
				continue
			}
			dropped++
		}
		s.writeFailed(entry.agentID)
	}
	if dropped > 0 {
		log.Printf("[host_store] outcome queue full: %d updates dropped", dropped)
	}
}

// runOutcomeWriter writes queued outcome updates, in order, until the security writer closes the queue.
func (s *HostEventStore) runOutcomeWriter() {
	batch := make([]secWriteEntry, 0, 200)
	for entry := range s.outCh {
		batch = append(batch[:0], entry)
		for len(batch) < cap(batch) && len(s.outCh) > 0 {
			batch = append(batch, <-s.outCh)
		}
		for _, entry := range batch {
			s.outShare.release(entry.agentID)
		}
		s.writeOutcomes(batch)
	}
}

// writeOutcomes stores outcome updates, the last one of each event winning, and counts each update
// that reached no event against its agent.
func (s *HostEventStore) writeOutcomes(batch []secWriteEntry) {
	var keys []eventKey
	latest := map[eventKey]TraceEventRow{}
	updates := map[eventKey]int{}
	for _, entry := range batch {
		e := entry.e
		if e.EventTime.IsZero() || (e.EventID == "" && e.ProcessStartNS == "") {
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

	now := time.Now()
	var order []outcomeGroup
	groups := map[outcomeGroup][]outcomeRow{}
	for n, k := range keys {
		e := latest[k]
		row := outcomeRow{n: n, from: e.EventTime, to: e.EventTime,
			set: []any{traceOutcome(e.SignalOutcome), e.SignalError, traceOutcome(e.ActivityOutcome)}}
		if k.eventID != "" {
			// An event dated far ahead of this server was stored under its receive time.
			if row.from.After(now) {
				row.from = now.Add(-time.Hour)
			}
			row.find = []any{k.eventID, row.from, row.to, n}
		} else {
			row.find = []any{e.EventTime, e.PID, e.TID, e.EventType, e.ProcessStartNS, n}
		}
		g := outcomeGroup{agentID: k.agentID, day: row.from.Unix() / 86400, byID: k.eventID != ""}
		if groups[g] == nil {
			order = append(order, g)
		}
		groups[g] = append(groups[g], row)
	}

	found := make([]bool, len(keys))
	lost := 0
	var lastErr error
	for _, g := range order {
		rows := groups[g]
		slices.SortFunc(rows, func(a, b outcomeRow) int { return a.from.Compare(b.from) })
		ctx, cancel := context.WithTimeout(context.Background(), outcomeBudget)
		err := s.updateOutcomes(ctx, g, rows, found)
		cancel()
		for _, row := range rows {
			if found[row.n] {
				continue
			}
			for range updates[keys[row.n]] {
				s.writeFailed(g.agentID)
			}
			if err != nil {
				lost, lastErr = lost+updates[keys[row.n]], err
			}
		}
	}
	if lost > 0 {
		log.Printf("[host_store] %d outcome updates not written: %v", lost, lastErr)
	}
}

// updateOutcomes writes the rows of a group, ordered by time, and marks in found the events it
// updated. Updates far apart in a compressed chunk can pass the server's decompression limit, and one
// refused value fails a whole statement, so both are retried on each half.
func (s *HostEventStore) updateOutcomes(ctx context.Context, g outcomeGroup, rows []outcomeRow, found []bool) error {
	err := s.tryOutcomes(ctx, g, rows, found)
	var pgErr *pgconn.PgError
	if len(rows) > 1 && errors.As(err, &pgErr) && (pgErr.Code == "53400" || valueRefused(err)) {
		half := len(rows) / 2
		return errors.Join(s.updateOutcomes(ctx, g, rows[:half], found), s.updateOutcomes(ctx, g, rows[half:], found))
	}
	return err
}

// storedOutcome is one row an update changes.
type storedOutcome struct {
	n  int
	id int64
	at time.Time
}

func (s *HostEventStore) tryOutcomes(ctx context.Context, g outcomeGroup, rows []outcomeRow, found []bool) error {
	find := findOutcomeByProcess
	if g.byID {
		find = findOutcomeByID
	}
	lo, hi := rows[0].from, rows[0].to
	columns := make([][]any, len(rows[0].find))
	set := make(map[int][]any, len(rows))
	for _, row := range rows {
		if row.to.After(hi) {
			hi = row.to
		}
		for c, v := range row.find {
			columns[c] = append(columns[c], v)
		}
		set[row.n] = row.set
	}
	var match storedOutcome
	var matches []storedOutcome
	if err := s.eachOutcomeRow(ctx, find, g.agentID, lo, hi, columns, []any{&match.n, &match.id, &match.at},
		func() { matches = append(matches, match) }); err != nil {
		return err
	}
	slices.SortFunc(matches, func(a, b storedOutcome) int { return a.at.Compare(b.at) })
	for len(matches) > 0 {
		end := 1
		for end < len(matches) && matches[end].at.Sub(matches[0].at) <= outcomeSpan {
			end++
		}
		if err := s.setOutcomes(ctx, g.agentID, matches[:end], set, found); err != nil {
			return err
		}
		matches = matches[end:]
	}
	return nil
}

// setOutcomes changes the matched rows, which are in time order.
func (s *HostEventStore) setOutcomes(ctx context.Context, agentID string, matches []storedOutcome, set map[int][]any, found []bool) error {
	columns := make([][]any, 6) // id, event time, the three of set, n
	for _, m := range matches {
		for c, v := range []any{m.id, m.at, set[m.n][0], set[m.n][1], set[m.n][2], m.n} {
			columns[c] = append(columns[c], v)
		}
	}
	var n int
	return s.eachOutcomeRow(ctx, setOutcomesByKey, agentID, matches[0].at, matches[len(matches)-1].at, columns,
		[]any{&n}, func() { found[n] = true })
}

// eachOutcomeRow runs one of the statements and scans each row it returns into dest.
func (s *HostEventStore) eachOutcomeRow(ctx context.Context, sql, agentID string, lo, hi time.Time, columns [][]any, dest []any, each func()) error {
	// A generic plan cannot tell which chunks the range rules out and would decompress all of them.
	args := []any{pgx.QueryExecModeCacheDescribe, agentID, lo, hi}
	for _, column := range columns {
		args = append(args, column)
	}
	res, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer res.Close()
	for res.Next() {
		if err := res.Scan(dest...); err != nil {
			return err
		}
		each()
	}
	return res.Err()
}
