package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
)

const enforcementCoverageMigration = 131

// TestMigrationEnforcementCoverage covers 000131 on data: a trace policy and a desired state that
// exist before it read as standard and unchanged, the down migration removes the column, keeps the
// policy and takes protocol rules and their settings out of stored states, the up migration applies
// again, and both files run twice without error. It ends with every migration rolled back.
//
// Same opt-in as TestMigrationsRoundTrip: WAFIO_TEST_MIGRATIONS_DSN must point at an EMPTY
// throwaway database.
func TestMigrationEnforcementCoverage(t *testing.T) {
	dsn := os.Getenv("WAFIO_TEST_MIGRATIONS_DSN")
	if dsn == "" {
		t.Skip("set WAFIO_TEST_MIGRATIONS_DSN to an empty throwaway database")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var tables int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'schema_migrations'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("refusing to run: database is not empty (%d tables)", tables)
	}

	dir, err := filepath.Abs(filepath.Join("..", "..", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	prev := previousMigration(t, dir, enforcementCoverageMigration)
	m, err := migrate.New("file://"+dir, dsn)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Migrate(prev); err != nil {
		t.Fatalf("migrate to %d: %v", prev, err)
	}

	value := func(sql string, args ...any) string {
		t.Helper()
		var v string
		if err := conn.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return v
	}
	user := value(`INSERT INTO users(email,password_hash) VALUES('coverage@migration.test','x') RETURNING id`)
	project := value(`INSERT INTO projects(user_id,name,code) VALUES($1,'coverage','PRJ-C131') RETURNING id`, user)
	agent := value(`INSERT INTO agents(user_id,project_id,name,kind,desired_state) VALUES($1,$2,'host-1','host',
		'{"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"}}') RETURNING id`, user, project)
	state := value(`SELECT desired_state::text FROM agents WHERE id = $1`, agent)
	value(`INSERT INTO ebpf_trace_policies (agent_id, policy_id, name, action, event_types, tags)
		VALUES ($1, 1, 'kill-nc', 'kill', '["execve"]', '[]') RETURNING id`, agent)

	columns := func() string {
		return value(`SELECT count(*)::text FROM information_schema.columns WHERE table_schema = 'public'
			AND table_name = 'ebpf_trace_policies' AND column_name = 'enforcement_coverage'`)
	}
	checkApplied := func(when string) {
		t.Helper()
		if got := value(`SELECT enforcement_coverage FROM ebpf_trace_policies WHERE agent_id = $1`, agent); got != "standard" {
			t.Fatalf("%s: a stored policy reads %q", when, got)
		}
		if got := value(`SELECT desired_state::text FROM agents WHERE id = $1`, agent); got != state {
			t.Fatalf("%s: desired state changed: %s", when, got)
		}
		if _, err := conn.Exec(ctx, `UPDATE ebpf_trace_policies SET enforcement_coverage = 'max'`); err == nil {
			t.Fatalf("%s: an unknown coverage was stored", when)
		}
	}
	runFile := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile(filepath.Join(dir, "000131_trace_policy_enforcement_coverage."+direction+".sql"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s a second time: %v", direction, err)
		}
	}

	if columns() != "0" {
		t.Fatal("the column is there before 000131")
	}
	if err := m.Migrate(enforcementCoverageMigration); err != nil {
		t.Fatalf("000131: %v", err)
	}
	checkApplied("after 000131")
	runFile("up")
	checkApplied("after a second up")

	// What a version before 000131 refuses, and states the down migration must leave alone.
	host := func(name string, state any) string {
		return value(`INSERT INTO agents(user_id,project_id,name,kind,desired_state) VALUES($1,$2,$3,'host',$4::jsonb)
			RETURNING id`, user, project, name, state)
	}
	stored := func(id string) string {
		return value(`SELECT desired_state::text FROM agents WHERE id = $1`, id)
	}
	changed := map[string]string{
		host("both", `{"_revision":"3","port_policy_config":{"enabled":true,"other_protocols_ingress":"deny","other_protocols_egress":"essential"},
			"port_policies":[{"port":22,"proto":"tcp"},{"port":0,"proto":"gre","direction":"ingress"},{"port":0,"proto":"esp","direction":"both"}]}`): `{"port_policies": [{"port": 22, "proto": "tcp"}], "port_policy_config": {"enabled": true}}`,
		host("rules-only", `{"_revision":"3","port_policy_config":null,"port_policies":[{"port":0,"proto":"47"}]}`):            `{"port_policies": [], "port_policy_config": null}`,
		host("setting-only", `{"_revision":"3","port_policy_config":{"other_protocols_egress":"allow"},"port_policies":null}`): `{"port_policies": null, "port_policy_config": {}}`,
	}
	kept := map[string]string{}
	for name, state := range map[string]string{
		"plain": `{"_revision":"3","port_policy_config":{"enabled":true},"port_policies":[{"port":22,"proto":"tcp"}]}`,
		"empty": `{}`,
	} {
		id := host(name, state)
		kept[id] = stored(id)
	}

	if err := m.Steps(-1); err != nil {
		t.Fatalf("000131 down: %v", err)
	}
	cleaned := map[string]string{}
	for id, want := range changed {
		cleaned[id] = stored(id)
		if got := value(`SELECT (desired_state - '_revision')::text FROM agents WHERE id = $1`, id); got != want {
			t.Errorf("down left %s, want %s", got, want)
		}
		if value(`SELECT ((desired_state ->> '_revision')::bigint > 3)::text FROM agents WHERE id = $1`, id) != "true" {
			t.Errorf("down did not move the revision: %s", cleaned[id])
		}
	}
	runFile("down")
	for id, want := range cleaned {
		kept[id] = want // a second run changes nothing
	}
	for id, want := range kept {
		if got := stored(id); got != want {
			t.Errorf("a state that had to stay changed: %s, want %s", got, want)
		}
	}
	if columns() != "0" || value(`SELECT name FROM ebpf_trace_policies WHERE agent_id = $1`, agent) != "kill-nc" {
		t.Fatal("down left the column or lost the policy")
	}
	if err := m.Migrate(enforcementCoverageMigration); err != nil {
		t.Fatalf("000131 again: %v", err)
	}
	checkApplied("after down and up")

	if err := m.Down(); err != nil {
		t.Fatalf("down: %v", err)
	}
}
