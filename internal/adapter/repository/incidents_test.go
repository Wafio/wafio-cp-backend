package repository

import (
	"context"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

const testIncidentAgent = "test-incident-agent"

// incidentTestSetup returns a pool on TEST_DB_URL and a project of its own
// (owner user with a name, project, both removed at cleanup), so the DB tests
// built on it run on a freshly migrated, empty database instead of skipping
// when no project row happens to exist.
func incidentTestSetup(t *testing.T) (*IncidentRepo, *pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	var userID, projectID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash, name) VALUES ($1, 'fixture-hash', 'repository test') RETURNING id`,
		uuid.NewString()+"@repo-fixture.test").Scan(&userID); err != nil {
		pool.Close()
		t.Fatalf("seed user: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`INSERT INTO projects (user_id, name, code) VALUES ($1, 'repository test', $2) RETURNING id`,
		userID, uuid.NewString()).Scan(&projectID); err != nil {
		pool.Close()
		t.Fatalf("seed project: %v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, 'owner') ON CONFLICT DO NOTHING`,
		projectID, userID); err != nil {
		pool.Close()
		t.Fatalf("seed member: %v", err)
	}
	// Callers close the returned pool with defer, which runs before
	// t.Cleanup, so the fixture is removed over a pool of its own.
	t.Cleanup(func() {
		cctx := context.Background()
		cp, err := pgxpool.New(cctx, dsn)
		if err != nil {
			t.Logf("fixture cleanup: %v", err)
			return
		}
		defer cp.Close()
		if _, err := cp.Exec(cctx, `DELETE FROM projects WHERE user_id = $1`, userID); err != nil {
			t.Logf("fixture cleanup projects: %v", err)
		}
		if _, err := cp.Exec(cctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Logf("fixture cleanup user: %v", err)
		}
	})
	cleanupIncidents(t, pool)
	return &IncidentRepo{pool: pool}, pool, projectID
}

func cleanupIncidents(t *testing.T, pool *pgxpool.Pool) {
	if _, err := pool.Exec(context.Background(),
		`DELETE FROM host_incidents WHERE agent_id=$1`, testIncidentAgent); err != nil {
		t.Logf("cleanup: %v", err)
	}
}

func TestIncidentUpsertDedupAndResolve(t *testing.T) {
	r, pool, projectID := incidentTestSetup(t)
	defer pool.Close()
	defer cleanupIncidents(t, pool)
	ctx := context.Background()

	base := domain.HostIncident{
		ProjectID: projectID, AgentID: testIncidentAgent, TechniqueID: "T1548.001",
		Comm: "evil", Tactic: "Privilege Escalation", Severity: 3, SeverityName: "high",
		SampleDesc: "setuid(0)",
	}
	if err := r.Upsert(ctx, base, 1); err != nil {
		t.Fatalf("upsert insert: %v", err)
	}
	// The sample follows the event that raised the severity, and no other one.
	same := base
	same.SampleDesc = "same severity"
	if err := r.Upsert(ctx, same, 1); err != nil {
		t.Fatalf("upsert same severity: %v", err)
	}
	if got := sampleOf(t, pool, projectID); got != "setuid(0)" {
		t.Fatalf("an event of the same severity changed the sample to %q", got)
	}
	hi := base
	hi.SampleDesc = "openat /etc/shadow"
	hi.Severity = 4
	hi.SeverityName = "critical"
	if err := r.Upsert(ctx, hi, 2); err != nil {
		t.Fatalf("upsert bump: %v", err)
	}
	lower := base
	lower.SampleDesc = "lower severity"
	if err := r.Upsert(ctx, lower, 1); err != nil {
		t.Fatalf("upsert lower severity: %v", err)
	}
	if got := sampleOf(t, pool, projectID); got != "openat /etc/shadow" {
		t.Fatalf("sample = %q, want the event that raised the severity", got)
	}
	// A completed chain is named at the same severity too, once.
	for _, desc := range []string{"execve sh [correlation:First_Chain]", "execve sh [correlation:Second_Chain]", "openat /etc/passwd"} {
		chain := hi
		chain.SampleDesc = desc
		if err := r.Upsert(ctx, chain, 0); err != nil {
			t.Fatalf("upsert %q: %v", desc, err)
		}
	}
	if got := sampleOf(t, pool, projectID); got != "execve sh [correlation:First_Chain]" {
		t.Fatalf("sample = %q, want the first that names a chain", got)
	}
	list, total, err := r.List(ctx, projectID, "", 50, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	// filter to our test agent (project may hold other incidents)
	var mine []domain.HostIncident
	for _, i := range list {
		if i.AgentID == testIncidentAgent {
			mine = append(mine, i)
		}
	}
	if len(mine) != 1 {
		t.Fatalf("expected 1 test incident, got %d (total=%d)", len(mine), total)
	}
	if mine[0].EventCount != 5 || mine[0].SeverityName != "critical" {
		t.Fatalf("expected count=5 sev=critical, got count=%d sev=%s", mine[0].EventCount, mine[0].SeverityName)
	}
	if _, err := r.Resolve(ctx, projectID, mine[0].ID, "user1"); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if err := r.Upsert(ctx, base, 1); err != nil {
		t.Fatalf("upsert after resolve: %v", err)
	}
	list, _, _ = r.List(ctx, projectID, "", 50, 0)
	cnt := 0
	for _, i := range list {
		if i.AgentID == testIncidentAgent {
			cnt++
		}
	}
	if cnt != 2 {
		t.Fatalf("expected 2 incidents after resolve+new, got %d", cnt)
	}
}

// A program at another path has an incident of its own, whatever the state of the others. Events without a
// path are grouped by name.
func TestIncidentsByProgramPath(t *testing.T) {
	r, pool, projectID := incidentTestSetup(t)
	defer pool.Close()
	defer cleanupIncidents(t, pool)
	ctx := context.Background()
	up := func(comm, path string, severity int, sample string) {
		t.Helper()
		if err := r.Upsert(ctx, domain.HostIncident{
			ProjectID: projectID, AgentID: testIncidentAgent, TechniqueID: "T1083", Comm: comm, SeverityName: "high",
			Severity: severity, SampleDesc: sample, ExePath: path, ExeOnHost: path != "",
		}, 1); err != nil {
			t.Fatalf("%s: %v", sample, err)
		}
	}
	// got is, for each incident of comm, "path severity sample count".
	got := func(comm string) map[string]bool {
		t.Helper()
		list, _, err := r.List(ctx, projectID, "", 200, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, i := range list {
			if i.Comm == comm {
				out[fmt.Sprintf("%s %d %s %d", i.ExePath, i.Severity, i.SampleDesc, i.EventCount)] = true
			}
		}
		return out
	}
	want := func(comm string, rows ...string) {
		t.Helper()
		expect := map[string]bool{}
		for _, row := range rows {
			expect[row] = true
		}
		if have := got(comm); !maps.Equal(have, expect) {
			t.Fatalf("%s: incidents %v, want %v", comm, have, expect)
		}
	}

	up("agent", "/opt/a", 4, "one")
	up("agent", "/tmp/a", 3, "two")
	want("agent", "/opt/a 4 one 1", "/tmp/a 3 two 1")
	// The mark of a deleted file is the same program. No path is not.
	up("agent", "/tmp/a (deleted)", 3, "three")
	up("agent", "", 4, "four")
	up("agent", "", 4, "five")
	want("agent", "/opt/a 4 one 1", "/tmp/a 3 two 2", " 4 four 2")

	// An incident without a path stays without one, and a later event with a path has its own.
	up("late", "", 3, "none")
	up("late", "/opt/l", 3, "path")
	want("late", " 3 none 1", "/opt/l 3 path 1")

	// Writers at the same time: one incident for each path, and no more paths than the bound.
	var wg sync.WaitGroup
	errs := make(chan error, 4*(incidentMaxPaths+5))
	for range 4 {
		for n := range incidentMaxPaths + 5 {
			wg.Go(func() {
				errs <- r.Upsert(ctx, domain.HostIncident{ProjectID: projectID, AgentID: testIncidentAgent, TechniqueID: "T1083",
					Comm: "many", Severity: 3, SeverityName: "high", SampleDesc: "s", ExePath: fmt.Sprintf("/tmp/%d/many", n)}, 1)
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var withPath, without, events int
	if err := pool.QueryRow(ctx, `SELECT count(exe_path), count(*)-count(exe_path), sum(event_count) FROM host_incidents
		WHERE project_id=$1 AND comm='many'`, projectID).Scan(&withPath, &without, &events); err != nil {
		t.Fatal(err)
	}
	if withPath != incidentMaxPaths || without != 1 || events != 4*(incidentMaxPaths+5) {
		t.Fatalf("%d incidents with a path, %d without, %d events", withPath, without, events)
	}
	// A path longer than an index row is kept.
	up("long", "/"+strings.Repeat("0123456789abcdef/", 240), 3, "long")
}

func sampleOf(t *testing.T, pool *pgxpool.Pool, projectID string) string {
	t.Helper()
	var sample string
	if err := pool.QueryRow(context.Background(),
		`SELECT sample_description FROM host_incidents WHERE project_id=$1 AND agent_id=$2 AND status <> 'resolved'`,
		projectID, testIncidentAgent).Scan(&sample); err != nil {
		t.Fatalf("sample: %v", err)
	}
	return sample
}

func setAutoClose(t *testing.T, pool *pgxpool.Pool, projectID string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`UPDATE projects SET incident_auto_close = true WHERE id = $1`, projectID); err != nil {
		t.Fatalf("switch auto close on: %v", err)
	}
}

func TestIncidentResolveStaleOnlyWhereTheProjectAsks(t *testing.T) {
	r, pool, on := incidentTestSetup(t)
	defer pool.Close()
	defer cleanupIncidents(t, pool)
	ctx := context.Background()
	var off string
	if err := pool.QueryRow(ctx,
		`INSERT INTO projects (user_id, name, code) SELECT user_id, 'setting off', $1 FROM projects WHERE id = $2 RETURNING id`,
		uuid.NewString(), on).Scan(&off); err != nil {
		t.Fatalf("seed second project: %v", err)
	}
	setAutoClose(t, pool, on)
	if _, err := pool.Exec(ctx, `INSERT INTO host_incidents
		(project_id, agent_id, technique_id, comm, severity, severity_name, status, last_seen_at)
		VALUES ($1,$3,'T1','stale',4,'critical','open', now()-interval '15 days'),
		       ($1,$3,'T1','recent',4,'critical','open', now()-interval '13 days'),
		       ($1,$3,'T1','acked',4,'critical','acknowledged', now()-interval '15 days'),
		       ($2,$3,'T1','stale',4,'critical','open', now()-interval '15 days')`,
		on, off, testIncidentAgent); err != nil {
		t.Fatalf("seed: %v", err)
	}
	state := func() map[string]string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT CASE WHEN project_id = $1 THEN 'on/' ELSE 'off/' END || comm, status || ' ' || coalesce(resolved_by, '')
			FROM host_incidents WHERE agent_id = $2`, on, testIncidentAgent)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]string{}
		for rows.Next() {
			var key, value string
			if err := rows.Scan(&key, &value); err != nil {
				t.Fatal(err)
			}
			got[key] = value
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := map[string]string{"on/stale": "resolved auto", "on/recent": "open ", "on/acked": "acknowledged ", "off/stale": "open "}
	for range 2 { // a second run finds nothing left
		if _, err := r.ResolveStale(ctx); err != nil {
			t.Fatalf("resolve stale: %v", err)
		}
		if got := state(); !maps.Equal(got, want) {
			t.Fatalf("incidents = %v, want %v", got, want)
		}
	}
	var entries int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM agent_audit a JOIN host_incidents h ON h.id::text = a.target_id
		WHERE a.project_id = $1 AND a.actor_user_id IS NULL AND a.action = 'incident.resolved'
		  AND a.target_type = 'incident' AND a.metadata ->> 'resolved_by' = 'auto' AND h.comm = 'stale'`, on).Scan(&entries); err != nil {
		t.Fatal(err)
	}
	if entries != 1 {
		t.Fatalf("audit entries without an actor = %d, want 1", entries)
	}

	// A new event for the closed key opens a new incident.
	if err := r.Upsert(ctx, domain.HostIncident{ProjectID: on, AgentID: testIncidentAgent, TechniqueID: "T1", Comm: "stale",
		Severity: 2, SeverityName: "medium"}, 1); err != nil {
		t.Fatalf("upsert after auto resolve: %v", err)
	}
	var open, resolved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'open'), count(*) FILTER (WHERE status = 'resolved')
		FROM host_incidents WHERE project_id = $1 AND comm = 'stale'`, on).Scan(&open, &resolved); err != nil {
		t.Fatal(err)
	}
	if open != 1 || resolved != 1 {
		t.Fatalf("after a new event: %d open, %d resolved, want 1 and 1", open, resolved)
	}

	// Switched on later, the next run closes what is already old.
	setAutoClose(t, pool, off)
	if _, err := r.ResolveStale(ctx); err != nil {
		t.Fatalf("resolve stale: %v", err)
	}
	if got := state()["off/stale"]; got != "resolved auto" {
		t.Fatalf("after switching on: %q", got)
	}
}

// A backlog larger than one batch closes in one run, and a row another transaction holds is left
// for the next one instead of blocking it.
func TestIncidentResolveStaleBacklogAndLockedRow(t *testing.T) {
	r, pool, projectID := incidentTestSetup(t)
	defer pool.Close()
	defer cleanupIncidents(t, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	setAutoClose(t, pool, projectID)
	const rows = 2*incidentResolveBatch + 5
	if _, err := pool.Exec(ctx, `INSERT INTO host_incidents
		(project_id, agent_id, technique_id, comm, severity, severity_name, last_seen_at)
		SELECT $1, $2, 'T1', 'c' || n, 3, 'high', now()-interval '15 days' FROM generate_series(1, $3::int) n`,
		projectID, testIncidentAgent, rows); err != nil {
		t.Fatalf("seed: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM host_incidents WHERE project_id = $1 AND comm = 'c7' FOR UPDATE`, projectID); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if n, err := r.ResolveStale(ctx); err != nil || n != rows-1 {
		t.Fatalf("resolved %d (%v), want %d", n, err, rows-1)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := r.ResolveStale(ctx); err != nil || n != 1 {
		t.Fatalf("resolved %d (%v) after the lock was released, want 1", n, err)
	}
}

// The deletion of a project holds its row and then waits for its incidents.
func TestIncidentResolveStaleLeavesOutAProjectBeingDeleted(t *testing.T) {
	r, pool, projectID := incidentTestSetup(t)
	defer pool.Close()
	defer cleanupIncidents(t, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	setAutoClose(t, pool, projectID)
	if _, err := pool.Exec(ctx, `INSERT INTO host_incidents
		(project_id, agent_id, technique_id, comm, severity, severity_name, last_seen_at)
		VALUES ($1, $2, 'T1', 'c', 3, 'high', now()-interval '15 days')`, projectID, testIncidentAgent); err != nil {
		t.Fatalf("seed: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM projects WHERE id = $1 FOR UPDATE`, projectID); err != nil {
		t.Fatalf("lock: %v", err)
	}
	if n, err := r.ResolveStale(ctx); err != nil || n != 0 {
		t.Fatalf("resolved %d (%v) while the project row was locked, want 0", n, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := r.ResolveStale(ctx); err != nil || n != 1 {
		t.Fatalf("resolved %d (%v) after the lock was released, want 1", n, err)
	}
}
