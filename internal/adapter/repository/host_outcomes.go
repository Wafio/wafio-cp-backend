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
	// The outcome writer serves the accounts in turns: a slice of one account's updates, looked for
	// outcomeStep at a time, none looked for after outcomeShare, and the turn cut after outcomeBudget,
	// sooner when others wait.
	outcomeSlice           = 50
	outcomeStep            = 10
	outcomeShare           = time.Second
	outcomeBudget          = 10 * time.Second
	outcomeContendedBudget = 4 * time.Second
	// outcomeSpan bounds the event times one statement changes: a compressed chunk decompresses all of
	// the agent's rows between them.
	outcomeSpan = time.Second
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
// events are committed. It never waits: an update the queue has no room for is counted as rejected.
// down: the database did not answer the copy, and asking it again would only spend another timeout.
func (s *HostEventStore) queueOutcomes(batch []secWriteEntry, down bool) {
	dropped := map[string]int{} // by account
	for _, entry := range batch {
		if !entry.e.OutcomeUpdate {
			continue
		}
		if down {
			s.writeFailed(entry.agentID)
			continue
		}
		owner, _ := s.owners.Load(entry.agentID)
		account, _ := owner.(string)
		// Held until written, and this is the only sender, so an admitted row does not wait.
		if s.outShare.take(account, entry.agentID, 1, cap(s.outCh)-s.outShare.total()) {
			s.outCh <- entry
			continue
		}
		dropped[account]++
		s.ingestionCounter(entry.agentID).rejected.Add(1)
	}
	for account, n := range dropped {
		log.Printf("[host_store] outcome queue full: %d updates of account %q dropped", n, account)
	}
}

// runOutcomeWriter writes queued outcome updates, those of one account in order, until the security
// writer closes the queue and none wait. Accounts take turns, so a flood of one delays the others by
// a turn and not by all it queued.
func (s *HostEventStore) runOutcomeWriter() {
	var turns []string // accounts with updates waiting, the next one first
	waiting := map[string][]secWriteEntry{}
	add := func(entry secWriteEntry) {
		owner, _ := s.owners.Load(entry.agentID)
		account, _ := owner.(string)
		if len(waiting[account]) == 0 {
			turns = append(turns, account)
		}
		waiting[account] = append(waiting[account], entry)
	}
	for {
		if len(turns) == 0 {
			entry, ok := <-s.outCh
			if !ok {
				return
			}
			add(entry)
		}
		for len(s.outCh) > 0 {
			add(<-s.outCh)
		}
		account := turns[0]
		turns = turns[1:]
		queue := waiting[account]
		n := min(len(queue), outcomeSlice)
		budget := outcomeBudget
		if len(turns) > 0 {
			budget = outcomeContendedBudget
		}
		left := s.writeOutcomes(queue[:n], budget)
		queue = queue[n:]
		if len(left) > 0 {
			queue = append(left, queue...)
		}
		if len(queue) == 0 {
			delete(waiting, account)
			continue
		}
		waiting[account] = queue
		turns = append(turns, account)
	}
}

// outcomeTurn is one account's turn at the outcome writer.
type outcomeTurn struct {
	ctx            context.Context
	until          time.Time // no search starts after this
	found, missed  []bool    // by row number: the row was updated, or no event matches it
	settled, ended bool      // a row was updated or missed, the share of time ran out
	blocked        bool      // the time ran out while matched rows waited to be written
}

// over says whether to leave the rest for the next turn: only once a row is settled, so that every
// turn that leaves rows also shortens the queue.
func (t *outcomeTurn) over() bool {
	t.ended = t.ended || t.settled && time.Now().After(t.until)
	return t.ended
}

// writeOutcomes stores outcome updates, the last one of each event winning, and counts each update
// that reached no event against its agent. It returns the updates the turn had no time for.
func (s *HostEventStore) writeOutcomes(batch []secWriteEntry, budget time.Duration) (left []secWriteEntry) {
	var keys []eventKey
	var latest []TraceEventRow
	numbers := map[eventKey]int{}
	of := make([]int, len(batch)) // each entry's row number, -1 without an identity
	for i, entry := range batch {
		e := entry.e
		if e.EventTime.IsZero() || (e.EventID == "" && e.ProcessStartNS == "") {
			of[i] = -1
			s.writeFailed(entry.agentID)
			continue
		}
		k := eventKey{agentID: entry.agentID, eventID: e.EventID, micros: e.EventTime.UnixMicro()}
		if e.EventID == "" {
			k.pid, k.tid, k.eventType, k.processStartNS = e.PID, e.TID, e.EventType, e.ProcessStartNS
		}
		n, seen := numbers[k]
		if !seen {
			n = len(keys)
			numbers[k], keys, latest = n, append(keys, k), append(latest, e)
		}
		of[i], latest[n] = n, e
	}

	now := time.Now()
	var order []outcomeGroup
	groups := map[outcomeGroup][]outcomeRow{}
	for n, k := range keys {
		e := latest[n]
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

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	t := &outcomeTurn{ctx: ctx, until: now.Add(outcomeShare), found: make([]bool, len(keys)), missed: make([]bool, len(keys))}
	var lastErr error
	for _, g := range order {
		rows := groups[g]
		slices.SortFunc(rows, func(a, b outcomeRow) int { return a.from.Compare(b.from) })
		for step := range slices.Chunk(rows, outcomeStep) {
			if err := s.updateOutcomes(t, g, step); err != nil {
				lastErr = err
			}
		}
	}

	again := t.settled && (t.ended || ctx.Err() != nil)
	lost := 0
	for i, entry := range batch {
		switch n := of[i]; {
		case n < 0 || t.found[n]:
		case again && !t.missed[n]:
			left = append(left, entry)
			continue
		// Compressing a chunk holds its rows' writes back for a while: what the turn could not
		// settle for that goes back once.
		case t.blocked && !t.missed[n] && !entry.retried:
			entry.retried = true
			left = append(left, entry)
			continue
		default:
			s.writeFailed(entry.agentID)
			if !t.missed[n] {
				lost++
			}
		}
		s.outShare.release(entry.agentID)
	}
	if lost > 0 && lastErr != nil {
		log.Printf("[host_store] %d outcome updates not written: %v", lost, lastErr)
	}
	return left
}

// updateOutcomes writes the rows of a group, ordered by time, and marks in t the events it updated
// or found no row for. Updates far apart in a compressed chunk can pass the server's decompression limit, and one
// refused value fails a whole statement, so both are retried on each half.
func (s *HostEventStore) updateOutcomes(t *outcomeTurn, g outcomeGroup, rows []outcomeRow) error {
	err := s.tryOutcomes(t, g, rows)
	var pgErr *pgconn.PgError
	if len(rows) > 1 && errors.As(err, &pgErr) && (pgErr.Code == "53400" || valueRefused(err)) {
		half := len(rows) / 2
		return errors.Join(s.updateOutcomes(t, g, rows[:half]), s.updateOutcomes(t, g, rows[half:]))
	}
	return err
}

// storedOutcome is one row an update changes.
type storedOutcome struct {
	n  int
	id int64
	at time.Time
}

func (s *HostEventStore) tryOutcomes(t *outcomeTurn, g outcomeGroup, rows []outcomeRow) error {
	if t.over() {
		return nil
	}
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
	if err := s.eachOutcomeRow(t.ctx, find, g.agentID, lo, hi, columns, []any{&match.n, &match.id, &match.at},
		func() { matches = append(matches, match) }); err != nil {
		return err
	}
	for _, row := range rows {
		t.missed[row.n] = true
	}
	for _, m := range matches {
		t.missed[m.n] = false
	}
	t.settled = t.settled || slices.ContainsFunc(rows, func(row outcomeRow) bool { return t.missed[row.n] })
	slices.SortFunc(matches, func(a, b storedOutcome) int { return a.at.Compare(b.at) })
	// What a search found is written whatever the time: dropping it would search for it again.
	for len(matches) > 0 {
		end := 1
		for end < len(matches) && matches[end].at.Sub(matches[0].at) <= outcomeSpan {
			end++
		}
		if err := s.setOutcomes(t.ctx, g.agentID, matches[:end], set, t.found); err != nil {
			t.blocked = t.blocked || t.ctx.Err() != nil
			return err
		}
		t.settled = true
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
