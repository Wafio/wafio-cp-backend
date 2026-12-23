package repository

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// refusingCopy is a COPY that, like PostgreSQL, stores nothing of a part that holds a bad row.
type refusingCopy struct {
	stored []string
	calls  int
}

func (c *refusingCopy) copyPart(part [][]any) error {
	c.calls++
	for _, row := range part {
		if strings.HasPrefix(row[1].(string), "bad") {
			return &pgconn.PgError{Code: "22021"}
		}
	}
	for _, row := range part {
		c.stored = append(c.stored, row[1].(string))
	}
	return nil
}

func TestWriteIsolatedCostsOnlyTheRefusedAgent(t *testing.T) {
	rows := [][]any{{"noisy", "n1"}, {"alice", "a1"}, {"noisy", "bad"}, {"bob", "b1"}, {"noisy", "n2"}, {"alice", "a2"}}
	c := &refusingCopy{}
	failed, _ := writeIsolated(rows, c.copyPart)
	slices.Sort(c.stored)
	if want := []string{"a1", "a2", "b1"}; !slices.Equal(c.stored, want) {
		t.Fatalf("stored %v, want %v", c.stored, want)
	}
	if !slices.Equal(failed, []string{"noisy", "noisy", "noisy"}) {
		t.Fatalf("failed %v, want noisy's three rows", failed)
	}
	// The whole batch, then one per agent.
	if c.calls != 1+3 {
		t.Fatalf("%d copies, want 4", c.calls)
	}
}

func TestWriteIsolatedSplitsOnlyWhenAValueIsRefused(t *testing.T) {
	for _, tc := range []struct {
		err   error
		calls int
	}{
		{&pgconn.PgError{Code: "22021"}, 3}, // bytes that are not text
		{&pgconn.PgError{Code: "23514"}, 3}, // constraint
		{&pgconn.PgError{Code: "54000"}, 3}, // index row too large
		{&pgconn.PgError{Code: "53100"}, 1}, // disk full
		{&pgconn.PgError{Code: "57014"}, 1}, // statement timeout
		{&pgconn.PgError{Code: "57P03"}, 1}, // starting up
		{&pgconn.PgError{Code: "25006"}, 1}, // read-only
		{errors.New("connection refused"), 1},
	} {
		calls := 0
		failed, _ := writeIsolated([][]any{{"a"}, {"b"}}, func([][]any) error {
			calls++
			return tc.err
		})
		if calls != tc.calls || !slices.Equal(failed, []string{"a", "b"}) {
			t.Errorf("%v: %d copies, failed %v; want %d copies", tc.err, calls, failed, tc.calls)
		}
	}
}

// A database that did not answer the copy is not asked for the outcome updates as well.
func TestFlushSkipsOutcomeUpdatesWhenTheDatabaseIsDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var connects atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connects.Add(1)
			_ = c.Close()
		}
	}()
	pool, err := pgxpool.New(context.Background(), "postgres://wafio@"+ln.Addr().String()+"/wafio?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := newHostEventStore(pool, nil, nil)
	defer store.Close()

	event := TraceEventRow{EventTime: time.Now(), EventID: "e1"}
	update := event
	update.OutcomeUpdate = true
	store.flushSecurityBatch([]secWriteEntry{{agentID: "a", e: event}, {agentID: "a", e: update}})
	if n, failed := connects.Load(), store.ingestionCounter("a").failed.Load(); n != 1 || failed != 2 {
		t.Fatalf("%d connections and %d rows failed, want 1 and 2", n, failed)
	}
}

// fillUnstorable fills every string, int and JSON field of the struct v points at with a value the database
// refuses, so a field added later cannot miss the cleaning.
func fillUnstorable(v any) {
	s := reflect.ValueOf(v).Elem()
	for i := range s.NumField() {
		switch f := s.Field(i); {
		case f.Type() == reflect.TypeFor[json.RawMessage]():
			f.SetBytes([]byte(`{"k\u0000":["v\u0000","\ud800",1e1000000]}`))
		case f.Kind() == reflect.String:
			f.SetString("a\x00b\xff")
		case f.Kind() == reflect.Int:
			f.SetInt(math.MaxInt64)
		}
	}
}

func assertStorable(t *testing.T, v any) {
	t.Helper()
	s := reflect.ValueOf(v)
	for i := range s.NumField() {
		name := s.Type().Field(i).Name
		switch f := s.Field(i); {
		case f.Type() == reflect.TypeFor[json.RawMessage]():
			if raw := f.Bytes(); !json.Valid(raw) || strings.Contains(string(raw), `\u0000`) || strings.Contains(string(raw), `\ud800`) || strings.Contains(string(raw), `,1e1000000`) {
				t.Errorf("%s = %s", name, raw)
			}
		case f.Kind() == reflect.String:
			if str := f.String(); strings.ContainsRune(str, 0) || !utf8.ValidString(str) {
				t.Errorf("%s = %q", name, str)
			}
		case f.Kind() == reflect.Int:
			if f.Int() > math.MaxInt32 {
				t.Errorf("%s = %d", name, f.Int())
			}
		}
	}
}

func TestSanitizeHostRows(t *testing.T) {
	var trace TraceEventRow
	fillUnstorable(&trace)
	assertStorable(t, sanitizeTraceEvent(trace))
	var enforcement EnforcementLogRow
	fillUnstorable(&enforcement)
	assertStorable(t, sanitizeEnforcement(enforcement))

	for in, want := range map[string]string{
		`{"b":1,"a":"x"}`: `{"a":"x","b":1}`,
		`null`:            `null`,
		`{"n":18446744073709551615,"s":"\u0000"}`: "{\"n\":18446744073709551615,\"s\":\"\uFFFD\"}",
		`[1e1000000,1E-99999,-2.5e+3,1e1000]`:     `["1e1000000","1E-99999",-2.5e+3,1e1000]`,
		`{"s":`:                                   ``,
		`{"a":1} junk`:                            ``,
	} {
		got := string(sanitizeStoredJSON(json.RawMessage(in)))
		if got != want {
			t.Errorf("%s became %s, want %s", in, got, want)
		}
	}
	long := strings.Repeat("é", maxIndexedTextLen)
	got := sanitizeTraceEvent(TraceEventRow{Category: long, EventID: long, Comm: long})
	if len(got.Category) > maxIndexedTextLen || len(got.EventID) > maxIndexedTextLen || got.Comm != long ||
		len(sanitizeEnforcement(EnforcementLogRow{Action: long}).Action) > maxIndexedTextLen {
		t.Errorf("indexed text not capped: category %d, event id %d", len(got.Category), len(got.EventID))
	}
}

// Against PostgreSQL: every row one agent can make unstorable through its text, JSON or integers is
// cleaned, so nothing is lost beside another agent's rows.
func TestDBHostRowsAreStoredAfterCleaning(t *testing.T) {
	pool, noisy, other := hostRowsDB(t)
	store := newHostEventStore(pool, nil, nil)
	now := time.Now()
	long := ""
	for range 400 {
		long += uuid.NewString() // random enough that the index cannot compress it away
	}
	event := TraceEventRow{EventTime: now, SeverityName: "critical", Comm: "sh"}
	bad := event
	bad.Comm, bad.Filename, bad.PID, bad.UID = "a\x00b", "\xff", math.MaxInt64, math.MaxInt64
	bad.Category, bad.EventID = long, long
	outcome := bad
	outcome.OutcomeUpdate, outcome.SignalOutcome = true, "accepted"
	for agent, events := range map[string][]TraceEventRow{noisy: {bad, event, outcome}, other: {event, event}} {
		if err := store.InsertSecurityEvents(agent, events); err != nil {
			t.Fatal(err)
		}
	}
	entry := EnforcementLogRow{EventTime: now, PolicyName: "p", EventData: json.RawMessage(`{"a":1}`)}
	cleanable := entry
	cleanable.PolicyName, cleanable.Action = "p\x00", long
	cleanable.EventData, cleanable.Tags = json.RawMessage(`{"a":"\u0000","n":1e1000000}`), json.RawMessage(`["\ud800"]`)
	for agent, entries := range map[string][]EnforcementLogRow{noisy: {cleanable, entry}, other: {entry, entry}} {
		if err := store.InsertEnforcementEntries(agent, entries); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	wantRows(t, pool, "host_security_events", map[string]int{noisy: 2, other: 2})
	wantRows(t, pool, "host_enforcement_events", map[string]int{noisy: 2, other: 2})
	var outcomeStored string
	if err := pool.QueryRow(context.Background(), `SELECT signal_outcome FROM host_security_events WHERE agent_id=$1 AND event_id<>''`, noisy).Scan(&outcomeStored); err != nil || outcomeStored != "accepted" {
		t.Errorf("outcome of the event with a long id: %q, %v", outcomeStored, err)
	}
	if h, o := store.ingestionCounter(noisy).failed.Load(), store.ingestionCounter(other).failed.Load(); h != 0 || o != 0 {
		t.Errorf("failed counters: noisy %d, other %d; want 0", h, o)
	}
}

// A row the database still refuses costs its agent's rows of the batch and nothing of another's. An
// event time beyond what timestamptz holds stands in for such a row.
func TestDBRefusedHostRowCostsOnlyItsAgent(t *testing.T) {
	pool, noisy, other := hostRowsDB(t)
	store := newHostEventStore(pool, nil, nil)
	defer store.Close()
	good := TraceEventRow{EventTime: time.Now(), SeverityName: "critical"}
	refused := good
	refused.EventTime = time.Date(295000, 1, 1, 0, 0, 0, 0, time.UTC)
	store.flushSecurityBatch([]secWriteEntry{{agentID: noisy, e: good}, {agentID: other, e: good}, {agentID: noisy, e: refused}, {agentID: other, e: good}})

	wantRows(t, pool, "host_security_events", map[string]int{noisy: 0, other: 2})
	if h, o := store.ingestionCounter(noisy).failed.Load(), store.ingestionCounter(other).failed.Load(); h != 2 || o != 0 {
		t.Errorf("failed counters: noisy %d, other %d; want 2 and 0", h, o)
	}
}

// hostRowsDB is the test database and two agent ids whose event rows are removed afterwards.
func hostRowsDB(t *testing.T) (pool *pgxpool.Pool, noisy, other string) {
	t.Helper()
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	noisy, other = uuid.NewString(), uuid.NewString()
	t.Cleanup(func() {
		for _, table := range []string{"host_security_events", "host_enforcement_events"} {
			_, _ = pool.Exec(ctx, `DELETE FROM `+table+` WHERE agent_id = ANY($1)`, []string{noisy, other})
		}
	})
	return pool, noisy, other
}

func wantRows(t *testing.T, pool *pgxpool.Pool, table string, want map[string]int) {
	t.Helper()
	for agent, rows := range want {
		var got int
		if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table+` WHERE agent_id=$1`, agent).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != rows {
			t.Errorf("%s of %s: %d rows, want %d", table, agent, got, rows)
		}
	}
}
