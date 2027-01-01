package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
)

const programPathMigration = 137

// TestMigrationProgramPath covers 000137 on data: rows from before it, one of them in a compressed
// chunk, have no path; the down migration removes the columns and keeps the rows, and both files run
// twice without error. It ends with every migration rolled back.
//
// Same opt-in as TestMigrationsRoundTrip: WAFIO_TEST_MIGRATIONS_DSN must point at an EMPTY
// throwaway database.
func TestMigrationProgramPath(t *testing.T) {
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
	if err := m.Migrate(previousMigration(t, dir, programPathMigration)); err != nil {
		t.Fatalf("migrate to before 000137: %v", err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	var user, project string
	if err := conn.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES('path@migration.test','x') RETURNING id`).Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `INSERT INTO projects(user_id,name,code) VALUES($1,'before','PRJ-C137') RETURNING id`, user).Scan(&project); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO host_incidents(project_id,agent_id,technique_id,comm,severity,severity_name,status)
		VALUES($1,'a','T1059','sh',3,'high','open')`, project)
	exec(`INSERT INTO host_security_events(agent_id,event_time) VALUES('a',now()-interval '3 days'),('a',now())`)
	exec(`SELECT compress_chunk(c, true) FROM show_chunks('host_security_events', older_than => interval '2 days') c`)

	runFile := func(direction string) {
		t.Helper()
		sql, err := os.ReadFile(filepath.Join(dir, "000137_program_path."+direction+".sql"))
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
	}
	// The counts of the path columns, and of the rows with no path once the columns exist.
	check := func(when string, columns int) {
		t.Helper()
		var got, events, incidents int
		if err := conn.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public'
				AND table_name IN ('host_security_events','host_incidents') AND column_name IN ('exe_path','exe_on_host')),
			(SELECT count(*) FROM host_security_events),
			(SELECT count(*) FROM host_incidents)`).Scan(&got, &events, &incidents); err != nil {
			t.Fatal(err)
		}
		if got != columns || events != 2 || incidents != 1 {
			t.Fatalf("%s: %d columns, %d events, %d incidents, want %d, 2, 1", when, got, events, incidents, columns)
		}
		if columns == 0 {
			return
		}
		var empty int
		if err := conn.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM host_security_events WHERE exe_path IS NULL AND exe_on_host IS NULL) +
			(SELECT count(*) FROM host_incidents WHERE exe_path IS NULL AND exe_on_host IS NULL)`).Scan(&empty); err != nil || empty != 3 {
			t.Fatalf("%s: %d rows without a path (%v), want 3", when, empty, err)
		}
	}

	if err := m.Migrate(programPathMigration); err != nil {
		t.Fatalf("000137: %v", err)
	}
	check("after 000137", 4)
	runFile("up")
	if err := m.Steps(-1); err != nil {
		t.Fatalf("000137 down: %v", err)
	}
	runFile("down")
	check("after down", 0)
	if err := m.Migrate(programPathMigration); err != nil {
		t.Fatalf("000137 again: %v", err)
	}
	check("after down and up", 4)

	if err := m.Down(); err != nil {
		t.Fatalf("down: %v", err)
	}
}
