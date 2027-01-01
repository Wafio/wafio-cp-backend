package repository

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// wrapperOpen is the account lookup of the Perl script behind psql and pg_dump, as the agent sends it.
func wrapperOpen(comm, exe string, uid, ret int) application.TraceEventPayload {
	ev := openOf(comm, "bash", "cron", "/etc/shadow", uid, false, ret, 524288, 3)
	ev.ExePath, ev.ExeOnHost = exe, exe != ""
	return ev
}

func TestToolReadRules(t *testing.T) {
	const perl = "/usr/bin/perl"
	for name, ev := range map[string]application.TraceEventPayload{
		"pg_dump as root":          wrapperOpen("pg_dump", perl, 0, 4),
		"psql as postgres":         wrapperOpen("psql", perl, 101, -13),
		"a name cut at 15 bytes":   wrapperOpen("pg_archiveclean", perl, 101, -13),
		"ps -L as root":            openOf("ps", "bash", "sshd", "/proc/12/task/13/environ", 0, false, 3, 0, 3),
		"ps -L as an ordinary one": openOf("ps", "bash", "sshd", "/proc/12/task/13/environ", 1000, false, 3, 0, 3),
	} {
		wantStored(t, name, ev, 2)
	}
	copied := wrapperOpen("pg_dump", "/tmp/perl", 101, -13)
	unconfirmed := wrapperOpen("pg_dump", perl, 0, 4)
	unconfirmed.ExeOnHost = false
	gshadow := wrapperOpen("pg_dump", perl, 0, 4)
	gshadow.Filename = "/etc/gshadow"
	for name, ev := range map[string]application.TraceEventPayload{
		"a shell":                       wrapperOpen("pg_dump", "/usr/bin/bash", 0, 4),
		"a Python":                      wrapperOpen("pg_dump", "/usr/bin/python3.12", 101, -13),
		"a copied Perl":                 copied,
		"an agent without the path":     wrapperOpen("pg_dump", "", 0, 4),
		"a path that is not confirmed":  unconfirmed,
		"Perl under its own name":       wrapperOpen("perl", perl, 0, 4),
		"a read that succeeds not root": wrapperOpen("pg_dump", perl, 101, 4),
		"descriptor 0 or no result":     wrapperOpen("pg_dump", perl, 101, 0),
		"a write":                       withFlags(wrapperOpen("pg_dump", perl, 0, 4), 1),
		"gshadow":                       gshadow,
		"another reader of a thread":    openOf("cat", "bash", "sshd", "/proc/12/task/13/environ", 1000, false, 3, 0, 3),
		"ps writing":                    openOf("ps", "bash", "sshd", "/proc/12/task/13/environ", 0, false, 3, 1, 3),
	} {
		wantOpens(t, name, ev)
	}

}

// A customer's rule at any priority the dashboard offers below 80 stands before the PostgreSQL rules, and
// the agent's filter keeps the order: a catch-all suppress drops an event only where no built-in is ahead of it.
func TestToolReadRulesKeepTheirPlace(t *testing.T) {
	root := wrapperOpen("pg_dump", "/usr/bin/perl", 0, 4)
	threads := openOf("ps", "bash", "sshd", "/proc/12/task/13/environ", 0, false, 3, 0, 3)
	for _, c := range []struct {
		name     string
		ev       application.TraceEventPayload
		priority int
		want     application.TraceForwardVerdict
	}{
		{"a custom rule first", root, 1, application.TraceForwardSuppressed},
		{"a custom rule just ahead", root, 79, application.TraceForwardSuppressed},
		{"PostgreSQL rule before a later one", root, 80, application.TraceForwardSend},
		{"thread rule before a later one", threads, 84, application.TraceForwardSend},
		{"an agent without the path", wrapperOpen("pg_dump", "", 0, 4), 80, application.TraceForwardSuppressed},
	} {
		rules := append(builtinRules("p", "h"), domain.DetectionRule{ID: "custom", Enabled: true, Action: domain.RuleActionSuppress,
			Priority: c.priority, Conditions: []domain.RuleCondition{{Field: "comm", Op: "eq", Value: c.ev.Comm}}})
		slices.SortStableFunc(rules, func(a, b domain.DetectionRule) int { return a.Priority - b.Priority })
		msg, _ := application.BuildTraceForwardFilter(rules, nil)
		filter, _, err := application.ParseTraceForwardFilter(msg)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(c.ev)
		if err != nil {
			t.Fatal(err)
		}
		if verdict, _ := filter.Decide(raw); verdict != c.want {
			t.Errorf("%s: %v, want %v", c.name, verdict, c.want)
		}
	}
}

// Rules of one priority and time are listed in the same order every time, the one the agent's filter takes.
func TestDBRulesOfOnePriorityHaveAFixedOrder(t *testing.T) {
	pool := traceSeedTestPool(t)
	ctx := context.Background()
	projectID, hostID := uuid.NewString(), uuid.NewString()
	for _, sql := range []string{`INSERT INTO projects VALUES('` + projectID + `')`, `INSERT INTO hosts VALUES('` + hostID + `')`} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewDetectionRulesRepo(pool).SeedBuiltinRules(ctx, projectID, hostID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE trace_detection_rules SET priority=80, created_at=now()`); err != nil {
		t.Fatal(err)
	}
	rules, err := NewDetectionRulesRepo(pool).ListRules(ctx, projectID, hostID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSortedFunc(rules, func(a, b domain.DetectionRule) int { return strings.Compare(a.ID, b.ID) }) {
		t.Fatal("rules of one priority and time are not ordered by id")
	}
}

// 000142 writes the rules builtinRules seeds, turns the thread rule off where the process viewer rule is off,
// writes no other row, and its down migration leaves the rules as they were.
func TestDBToolReadsMigration(t *testing.T) {
	pool := traceSeedTestPool(t)
	projectID := uuid.NewString()
	ctx := context.Background()
	repo := NewDetectionRulesRepo(pool)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	run := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile("../../../migrations/000142_tool_reads." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
	}
	rows := func(host string) string {
		t.Helper()
		var out string
		if err := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(concat_ws('|', name, description, enabled, action, conditions::text,
			severity_override, priority, tags::text), E'\n' ORDER BY name), '') FROM trace_detection_rules
			WHERE project_id=$1 AND host_id=$2`, projectID, host).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	exec(`INSERT INTO projects VALUES($1)`, projectID)
	added := []string{}
	for _, r := range toolReadRules(projectID) {
		added = append(added, r.Name)
	}
	hosts := []string{uuid.NewString(), uuid.NewString()}
	seeded := map[string]string{}
	before := map[string]string{}
	for i, host := range hosts {
		exec(`INSERT INTO hosts VALUES($1)`, host)
		if err := repo.SeedBuiltinRules(ctx, projectID, host); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			exec(`UPDATE trace_detection_rules SET enabled=false WHERE project_id=$1 AND host_id=$2
				AND name IN ('Downgrade process viewer environment reads', 'Downgrade process viewer thread environment reads')`, projectID, host)
		}
		seeded[host] = rows(host)
		exec(`DELETE FROM trace_detection_rules WHERE project_id=$1 AND host_id=$2 AND name = ANY($3)`, projectID, host, added)
		before[host] = rows(host)
		if before[host] == seeded[host] {
			t.Fatal("none of the rules was seeded")
		}
	}
	for _, direction := range []string{"up", "down", "up", "up"} {
		run(direction)
		for _, host := range hosts {
			want := seeded[host]
			if direction == "down" {
				want = before[host]
			}
			if got := rows(host); got != want {
				t.Fatalf("after %s, host %s:\n%s\nwant\n%s", direction, host, got, want)
			}
		}
	}
}
