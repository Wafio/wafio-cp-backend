package repository

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// Migration 000147 (TEST_DB_URL): a project that exists only records and a new one alerts, its hosts
// get the rules a new host is seeded with, and down removes what up made.
func TestDBBehaviourMigration(t *testing.T) {
	pool := traceSeedTestPool(t)
	ctx := context.Background()
	repo := NewDetectionRulesRepo(pool)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	text := func(sql string, args ...any) string {
		t.Helper()
		var out string
		if err := pool.QueryRow(ctx, sql, args...).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	run := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile("../../../migrations/000147_service_behaviour." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
	}
	exec(`CREATE TABLE users(id uuid PRIMARY KEY); CREATE TABLE host_incidents(id uuid PRIMARY KEY)`)
	projectID, hostID := uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO projects VALUES($1)`, projectID)
	exec(`INSERT INTO hosts VALUES($1)`, hostID)
	if err := repo.SeedBuiltinRules(ctx, projectID, hostID); err != nil {
		t.Fatal(err)
	}
	// A rule of the user's with a built-in's name does not stand for it.
	if _, err := repo.CreateRule(ctx, domain.DetectionRule{ProjectID: projectID, HostID: hostID, Name: behaviourRules(projectID)[0].Name,
		Enabled: true, Action: domain.RuleActionTag, Conditions: []domain.RuleCondition{{Field: "comm", Op: "eq", Value: "x"}}}); err != nil {
		t.Fatal(err)
	}
	rows := func() string {
		return text(`SELECT COALESCE(string_agg(concat_ws('|', name, built_in, description, enabled, action, conditions::text,
			severity_override, priority, tags::text), E'\n' ORDER BY name, built_in), '') FROM trace_detection_rules
			WHERE project_id=$1 AND host_id=$2`, projectID, hostID)
	}
	seeded := rows()
	exec(`DELETE FROM trace_detection_rules WHERE built_in AND tags = ARRAY['behaviour']`)
	before := rows()
	if before == seeded {
		t.Fatal("nothing to migrate")
	}
	alerts := func(project string) string {
		return text(`SELECT behaviour_alerts::text FROM projects WHERE id=$1`, project)
	}
	for _, direction := range []string{"up", "down", "up", "up"} {
		run(direction)
		want := seeded
		if direction == "down" {
			want = before
		}
		if got := rows(); got != want {
			t.Fatalf("after %s:\n%s\nwant\n%s", direction, got, want)
		}
		if direction == "down" {
			continue
		}
		if got := alerts(projectID); got != "false" {
			t.Fatalf("after %s an existing project alerts: %s", direction, got)
		}
		added := uuid.NewString()
		exec(`INSERT INTO projects(id) VALUES($1)`, added)
		if got := alerts(added); got != "true" {
			t.Fatalf("after %s a new project alerts: %s", direction, got)
		}
		exec(`DELETE FROM projects WHERE id=$1`, added)
	}
}
