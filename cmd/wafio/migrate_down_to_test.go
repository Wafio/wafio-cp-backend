package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
)

// TestMigrationsDownTo runs `wafio migrate down --to` against PostgreSQL. Destructive, so opt-in like
// TestMigrationsRoundTrip: WAFIO_TEST_MIGRATIONS_DSN must point at an EMPTY throwaway database. It ends
// with every migration rolled back, for the other migration tests.
func TestMigrationsDownTo(t *testing.T) {
	dsn := os.Getenv("WAFIO_TEST_MIGRATIONS_DSN")
	if dsn == "" {
		t.Skip("set WAFIO_TEST_MIGRATIONS_DSN to an empty throwaway database")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	for key, value := range map[string]string{"HOST": u.Hostname(), "PORT": u.Port(), "NAME": u.Path[1:],
		"USER": u.User.Username(), "PASSWORD": password, "SSLMODE": u.Query().Get("sslmode")} {
		t.Setenv("WAFIO_DATABASE_"+key, value)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var tables int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'schema_migrations'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("refusing to run: database is not empty (%d tables, err %v)", tables, err)
	}

	dir, err := filepath.Abs(filepath.Join("..", "..", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	wafio := func(args ...string) error {
		// cobra keeps the flags of the run before.
		for _, name := range []string{"steps", "to"} {
			f := migrateDownCmd.Flag(name)
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		}
		rootCmd.SetArgs(append([]string{"migrate", "--migrations", dir}, args...))
		return rootCmd.Execute()
	}
	t.Cleanup(func() { rootCmd.SetArgs(nil); migrationsDir = "" })
	version := func() int {
		t.Helper()
		var v int
		var dirty bool
		if err := conn.QueryRow(ctx, `SELECT version, dirty FROM schema_migrations`).Scan(&v, &dirty); err != nil || dirty {
			t.Fatalf("version %d, dirty %v, err %v", v, dirty, err)
		}
		return v
	}

	if err := wafio("up"); err != nil {
		t.Fatalf("up: %v", err)
	}
	head := version()
	if head <= 129 {
		t.Fatalf("head %d, want a version after 129", head)
	}
	for _, run := range []string{"first", "again"} {
		if err := wafio("down", "--to", "129"); err != nil || version() != 129 {
			t.Fatalf("down --to 129, %s run: version %d, err %v", run, version(), err)
		}
	}

	// Each of these is refused and leaves the database as it is.
	for name, args := range map[string][]string{
		"a version above the database":   {"--to", strconv.Itoa(head)},
		"a version without a file above": {"--to", strconv.Itoa(head + 1)},
		"a version without a file below": {"--to", "88"},
		"version 0":                      {"--to", "0"},
		"no version":                     {"--to", ""},
		"not a number":                   {"--to", "0x80"},
		"with --steps":                   {"--to", "128", "--steps", "1"},
	} {
		if err := wafio(append([]string{"down"}, args...)...); err == nil || version() != 129 {
			t.Errorf("%s: version %d, err %v", name, version(), err)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET dirty = true`); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"128", "129"} {
		if err := wafio("down", "--to", target); err == nil {
			t.Errorf("dirty schema: down --to %s ran", target)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET dirty = false`); err != nil {
		t.Fatal(err)
	}
	if v := version(); v != 129 {
		t.Fatalf("after the refused runs: version %d", v)
	}

	// The number as a file name writes it, and --steps as before.
	if err := wafio("down", "--to", "000128"); err != nil || version() != 128 {
		t.Fatalf("down --to 000128: version %d, err %v", version(), err)
	}
	if err := wafio("down", "--steps", "1"); err != nil || version() != 127 {
		t.Fatalf("down --steps 1: version %d, err %v", version(), err)
	}

	m, err := migrate.New("file://"+dir, dsn)
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Down(); err != nil {
		t.Fatalf("roll back the rest: %v", err)
	}
}
