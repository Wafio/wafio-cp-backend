package repository

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"
	"strings"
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

func TestCopyIsolatedCostsOnlyTheBadRows(t *testing.T) {
	rows := [][]any{{"noisy", "n1"}, {"alice", "a1"}, {"noisy", "bad"}, {"bob", "b1"}, {"noisy", "n2"}, {"alice", "a2"}}
	c := &refusingCopy{}
	failed := copyIsolated(rows, c.copyPart)
	slices.Sort(c.stored)
	if want := []string{"a1", "a2", "b1", "n1", "n2"}; !slices.Equal(c.stored, want) {
		t.Fatalf("stored %v, want %v", c.stored, want)
	}
	if !slices.Equal(failed, []string{"noisy"}) {
		t.Fatalf("failed %v, want noisy once", failed)
	}
	// The whole batch, one per agent, then only noisy's three rows.
	if c.calls != 1+3+3 {
		t.Fatalf("%d copies, want 7", c.calls)
	}
}

func TestCopyIsolatedDoesNotSplitWhenTheDatabaseIsUnreachable(t *testing.T) {
	calls := 0
	failed := copyIsolated([][]any{{"a"}, {"b"}}, func([][]any) error {
		calls++
		return errors.New("connection refused")
	})
	if calls != 1 || !slices.Equal(failed, []string{"a", "b"}) {
		t.Fatalf("calls %d, failed %v", calls, failed)
	}
}

// fillUnstorable fills every string, int and JSON field of the struct v points at with a value the database
// refuses, so a field added later cannot miss the cleaning.
func fillUnstorable(v any) {
	s := reflect.ValueOf(v).Elem()
	for i := range s.NumField() {
		switch f := s.Field(i); {
		case f.Type() == reflect.TypeFor[json.RawMessage]():
			f.SetBytes([]byte(`{"k\u0000":["v\u0000","\ud800"]}`))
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
			if raw := f.Bytes(); !json.Valid(raw) || strings.Contains(string(raw), `\u0000`) || strings.Contains(string(raw), `\ud800`) {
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

	for _, clean := range []string{`{"b":1,"a":"x"}`, `[]`, `null`} {
		if got := sanitizeStoredJSON(json.RawMessage(clean)); string(got) != clean {
			t.Errorf("clean JSON %s rewritten to %s", clean, got)
		}
	}
	if got := sanitizeStoredJSON(json.RawMessage(`{"n":18446744073709551615,"s":"\u0000"}`)); string(got) != `{"n":18446744073709551615,"s":"�"}` {
		t.Errorf("escaped NUL: %s", got)
	}
	if got := sanitizeStoredJSON(json.RawMessage(`{"s":`)); got != nil {
		t.Errorf("broken JSON kept: %s", got)
	}
}

// Against PostgreSQL: one agent's rows, some cleanable and one the database refuses however it is
// cleaned (a number jsonb cannot hold), share both writers with another agent's rows.
func TestDBRefusedHostRowsCostOnlyThemselves(t *testing.T) {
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
	sender, other := uuid.NewString(), uuid.NewString()
	t.Cleanup(func() {
		for _, table := range []string{"host_security_events", "host_enforcement_events"} {
			_, _ = pool.Exec(ctx, `DELETE FROM `+table+` WHERE agent_id = ANY($1)`, []string{sender, other})
		}
	})

	store := newHostEventStore(pool, nil, nil)
	now := time.Now()
	event := TraceEventRow{EventTime: now, SeverityName: "critical", Comm: "sh"}
	bad := event
	bad.Comm, bad.Filename, bad.PID, bad.UID = "a\x00b", "\xff", math.MaxInt64, math.MaxInt64
	for agent, events := range map[string][]TraceEventRow{sender: {bad, event}, other: {event, event}} {
		if err := store.InsertSecurityEvents(agent, events); err != nil {
			t.Fatal(err)
		}
	}
	entry := EnforcementLogRow{EventTime: now, PolicyName: "p", EventData: json.RawMessage(`{"a":1}`)}
	cleanable := entry
	cleanable.PolicyName, cleanable.EventData, cleanable.Tags = "p\x00", json.RawMessage(`{"a":"\u0000"}`), json.RawMessage(`["\ud800"]`)
	refused := entry
	refused.EventData = json.RawMessage(`{"a":1e1000000}`)
	for agent, entries := range map[string][]EnforcementLogRow{sender: {cleanable, refused, entry}, other: {entry, entry}} {
		if err := store.InsertEnforcementEntries(agent, entries); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	count := func(table, agent string) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE agent_id=$1`, agent).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, want := range []struct {
		table, agent string
		rows         int
	}{
		{"host_security_events", other, 2},
		{"host_security_events", sender, 2},
		{"host_enforcement_events", other, 2},
		{"host_enforcement_events", sender, 2},
	} {
		if got := count(want.table, want.agent); got != want.rows {
			t.Errorf("%s of %s: %d rows, want %d", want.table, want.agent, got, want.rows)
		}
	}
	if h, o := store.ingestionCounter(sender).failed.Load(), store.ingestionCounter(other).failed.Load(); h != 1 || o != 0 {
		t.Errorf("failed counters: sender %d, other %d; want 1 and 0", h, o)
	}
}
