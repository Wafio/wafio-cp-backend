package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
)

const incidentAutoCloseMigration = 135

// TestMigrationIncidentAutoClose covers 000135 on data: a project that exists before it reads as
// off, the down migration removes the column and keeps the project, the up migration applies
// again, and both files run twice without error. It ends with every migration rolled back.
//
// Same opt-in as TestMigrationsRoundTrip: WAFIO_TEST_MIGRATIONS_DSN must point at an EMPTY
// throwaway database.
func TestMigrationIncidentAutoClose(t *testing.T) {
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
	if err := m.Migrate(previousMigration(t, dir, incidentAutoCloseMigration)); err != nil {
		t.Fatalf("migrate to before 000135: %v", err)
	}

	var user, project string
	if err := conn.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES('autoclose@migration.test','x') RETURNING id`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `INSERT INTO projects(user_id,name,code) VALUES($1,'before','PRJ-C135') RETURNING id`, user).Scan(&project); err != nil {
		t.Fatal(err)
	}
	checkOff := func(when string) {
		t.Helper()
		var on bool
		if err := conn.QueryRow(ctx, `SELECT incident_auto_close FROM projects WHERE id = $1`, project).Scan(&on); err != nil || on {
			t.Fatalf("%s: incident_auto_close = %v (%v), want false", when, on, err)
		}
	}
	runFile := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile(filepath.Join(dir, "000135_project_incident_auto_close."+direction+".sql"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s a second time: %v", direction, err)
		}
	}

	if err := m.Migrate(incidentAutoCloseMigration); err != nil {
		t.Fatalf("000135: %v", err)
	}
	checkOff("after 000135")
	runFile("up")
	if err := m.Steps(-1); err != nil {
		t.Fatalf("000135 down: %v", err)
	}
	runFile("down")
	var columns, projects int
	if err := conn.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'projects' AND column_name = 'incident_auto_close'),
		(SELECT count(*) FROM projects WHERE id = $1)`, project).Scan(&columns, &projects); err != nil {
		t.Fatal(err)
	}
	if columns != 0 || projects != 1 {
		t.Fatalf("after down: %d columns, %d projects, want 0 and 1", columns, projects)
	}
	if err := m.Migrate(incidentAutoCloseMigration); err != nil {
		t.Fatalf("000135 again: %v", err)
	}
	checkOff("after down and up")

	if err := m.Down(); err != nil {
		t.Fatalf("down: %v", err)
	}
}
