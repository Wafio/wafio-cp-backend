package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
)

const incidentProgramKeyMigration = 141

// TestMigrationIncidentProgramKey covers 000141 on data: after it one process name has an unresolved
// incident for each path, and the down migration resolves all but the worst of them. It ends with every
// migration rolled back.
//
// Same opt-in as TestMigrationsRoundTrip: WAFIO_TEST_MIGRATIONS_DSN must point at an EMPTY
// throwaway database.
func TestMigrationIncidentProgramKey(t *testing.T) {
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
	m, err := migrate.New("file://"+dir, dsn)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Migrate(incidentProgramKeyMigration); err != nil {
		t.Fatalf("000141: %v", err)
	}
	var user, project string
	if err := conn.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES('key@migration.test','x') RETURNING id`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `INSERT INTO projects(user_id,name,code) VALUES($1,'key','PRJ-C141') RETURNING id`, user).Scan(&project); err != nil {
		t.Fatal(err)
	}
	insert := `INSERT INTO host_incidents(project_id,agent_id,technique_id,comm,severity,severity_name,exe_path)
		VALUES($1,'a','T1059','sh',$2,'high',$3)`
	for severity, path := range map[int]any{2: nil, 3: "/opt/sh", 4: "/tmp/sh"} {
		if _, err := conn.Exec(ctx, insert, project, severity, path); err != nil {
			t.Fatalf("incident of %v: %v", path, err)
		}
	}
	if _, err := conn.Exec(ctx, insert, project, 3, "/opt/sh (deleted)"); err == nil {
		t.Fatal("a second unresolved incident of one path was accepted")
	}

	if err := m.Migrate(previousMigration(t, dir, incidentProgramKeyMigration)); err != nil {
		t.Fatalf("000141 down: %v", err)
	}
	var open, severity, byTheSystem int
	if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status <> 'resolved'),
		max(severity) FILTER (WHERE status <> 'resolved'), count(*) FILTER (WHERE resolved_by = 'auto')
		FROM host_incidents`).Scan(&open, &severity, &byTheSystem); err != nil {
		t.Fatal(err)
	}
	if open != 1 || severity != 4 || byTheSystem != 2 {
		t.Fatalf("after down: %d unresolved of severity %d, %d resolved by the system, want 1, 4, 2", open, severity, byTheSystem)
	}
	if err := m.Migrate(incidentProgramKeyMigration); err != nil {
		t.Fatalf("000141 again: %v", err)
	}
	if err := m.Down(); err != nil {
		t.Fatalf("down: %v", err)
	}
}
