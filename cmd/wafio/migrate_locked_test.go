package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/config"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// migrationDB connects to the empty database of WAFIO_TEST_MIGRATIONS_DSN, points `wafio` at it and rolls every
// migration back at the end.
func migrationDB(t *testing.T) (dsn, dir string, conn *pgx.Conn) {
	t.Helper()
	dsn = os.Getenv("WAFIO_TEST_MIGRATIONS_DSN")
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
	if conn, err = pgx.Connect(context.Background(), dsn); err != nil {
		t.Fatalf("connect: %v", err)
	}
	var tables int
	if err := conn.QueryRow(context.Background(), `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = 'public' AND table_name <> 'schema_migrations'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("refusing to run: database is not empty (%d tables, err %v)", tables, err)
	}
	if dir, err = filepath.Abs(filepath.Join("..", "..", "migrations")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		migrationsDir = ""
		_, _ = conn.Exec(context.Background(), `UPDATE schema_migrations SET dirty = false`)
		m, err := migrate.New("file://"+dir, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.Close() }()
		if err := m.Down(); err != nil && err != migrate.ErrNoChange {
			t.Errorf("down: %v", err)
		}
		_ = conn.Close(context.Background())
	})
	return dsn, dir, conn
}

func runWafio(dir string, args ...string) error {
	for _, name := range []string{"steps", "to"} {
		f := migrateDownCmd.Flag(name)
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	}
	rootCmd.SetArgs(append([]string{"migrate", "--migrations", dir}, args...))
	return rootCmd.Execute()
}

func schemaVersion(t *testing.T, conn *pgx.Conn) (version int, dirty bool) {
	t.Helper()
	if err := conn.QueryRow(context.Background(), `SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatal(err)
	}
	return version, dirty
}

func hasColumn(t *testing.T, conn *pgx.Conn, table, column string) (ok bool) {
	t.Helper()
	if err := conn.QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_name = $1 AND column_name = $2)`, table, column).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// reader holds a transaction that read table, as a dump does, until the returned function is called.
func reader(t *testing.T, dsn, table string) (release func(), pid uint32) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SET application_name = 'nightly-dump'; BEGIN; SELECT count(*) FROM "+table); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = conn.Close(ctx) }) }
	t.Cleanup(release)
	return release, conn.PgConn().PID()
}

func fastRetries(t *testing.T, bound time.Duration) *lockedBuffer {
	t.Helper()
	oldTimeout, oldPause, oldBound := lockTimeout, retryPause, lockBound
	lockTimeout, retryPause, lockBound = 500*time.Millisecond, 100*time.Millisecond, bound
	out := &lockedBuffer{}
	log.SetOutput(out)
	t.Cleanup(func() {
		lockTimeout, retryPause, lockBound = oldTimeout, oldPause, oldBound
		log.SetOutput(os.Stderr)
	})
	return out
}

// TestMigrateWaitsForReader: a session that reads a table delays `migrate up` and `down` and does not fail them,
// and at the bound the schema is clean, with nothing of the blocked migration in it.
func TestMigrateWaitsForReader(t *testing.T) {
	dsn, dir, conn := migrationDB(t)
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up: %v", err)
	}
	head, _ := schemaVersion(t, conn)
	if err := runWafio(dir, "down", "--to", "134"); err != nil {
		t.Fatalf("down --to 134: %v", err)
	}

	// 000137 alters host_security_events, then host_incidents.
	log := fastRetries(t, time.Second)
	release, pid := reader(t, dsn, "host_incidents")
	err := runWafio(dir, "up")
	if err == nil || !strings.Contains(err.Error(), "pg_terminate_backend(") || !strings.Contains(err.Error(), `application "nightly-dump"`) {
		t.Fatalf("up at the bound: %v", err)
	}
	if v, dirty := schemaVersion(t, conn); v != 136 || dirty {
		t.Fatalf("at the bound: version %d, dirty %v, want 136, clean", v, dirty)
	}
	if hasColumn(t, conn, "host_security_events", "exe_path") {
		t.Fatal("the failed file left a column behind")
	}
	if !strings.Contains(log.String(), "in the way: pid ") || pid == 0 {
		t.Fatalf("no line names the session:\n%s", log.String())
	}

	lockBound = time.Minute
	time.AfterFunc(8*time.Second, release)
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up behind a reader that ends: %v", err)
	}
	if v, dirty := schemaVersion(t, conn); v != head || dirty {
		t.Fatalf("after up: version %d, dirty %v, want %d", v, dirty, head)
	}

	for _, down := range [][]string{{"down", "--to", "134"}, {"down", "--steps", strconv.Itoa(head - 134)}} {
		release, _ = reader(t, dsn, "host_incidents")
		time.AfterFunc(8*time.Second, release)
		if err := runWafio(dir, down...); err != nil {
			t.Fatalf("%v behind a reader that ends: %v", down, err)
		}
		if v, dirty := schemaVersion(t, conn); v != 134 || dirty {
			t.Fatalf("after %v: version %d, dirty %v, want 134", down, v, dirty)
		}
		release()
		if err := runWafio(dir, "up"); err != nil {
			t.Fatalf("up: %v", err)
		}
	}

	// A dump reads the version table too.
	if err := runWafio(dir, "down", "--to", "134"); err != nil {
		t.Fatalf("down --to 134: %v", err)
	}
	release, _ = reader(t, dsn, "schema_migrations")
	time.AfterFunc(2*time.Second, release)
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up while the version table is read: %v", err)
	}
	if v, dirty := schemaVersion(t, conn); v != head || dirty {
		t.Fatalf("after up: version %d, dirty %v, want %d", v, dirty, head)
	}
}

// TestMigrateRepairsDirty: `up` repairs what an interrupted run leaves, going up or down, and refuses the rest.
func TestMigrateRepairsDirty(t *testing.T) {
	_, dir, conn := migrationDB(t)
	ctx := context.Background()
	set := func(version int) {
		t.Helper()
		if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET version = $1, dirty = true`, version); err != nil {
			t.Fatal(err)
		}
	}
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up: %v", err)
	}
	head, _ := schemaVersion(t, conn)
	// marked is the version left dirty, at the one the database really has.
	for _, c := range []struct{ marked, at int }{
		{137, 136}, {137, 137}, {137, 138}, // up stopped before or after its file, down stopped before it
		{129, 130}, {head, head - 1}, {head, head},
	} {
		if c.at < head {
			if err := runWafio(dir, "down", "--to", strconv.Itoa(c.at)); err != nil {
				t.Fatalf("down --to %d: %v", c.at, err)
			}
		}
		set(c.marked)
		if err := runWafio(dir, "check"); err != nil {
			t.Fatalf("check of dirty %d: %v", c.marked, err)
		}
		if err := runWafio(dir, "down", "--to", "129"); err == nil || !strings.Contains(err.Error(), "migrate up` first") {
			t.Fatalf("down on a dirty schema: %v", err)
		}
		if err := runWafio(dir, "up"); err != nil {
			t.Fatalf("up from dirty %d over %d: %v", c.marked, c.at, err)
		}
		if v, dirty := schemaVersion(t, conn); v != head || dirty {
			t.Fatalf("after up: version %d, dirty %v, want %d", v, dirty, head)
		}
		if !hasColumn(t, conn, "host_security_events", "exe_path") {
			t.Fatalf("dirty %d over %d: a column is missing", c.marked, c.at)
		}
	}
	for _, version := range []int{128, head + 1} {
		set(version)
		for _, command := range []string{"check", "up"} {
			if err := runWafio(dir, command); err == nil || !strings.Contains(err.Error(), "restore the database") {
				t.Fatalf("%s of dirty %d: %v", command, version, err)
			}
		}
		if v, dirty := schemaVersion(t, conn); v != version || !dirty {
			t.Fatalf("a refused repair changed the version to %d, dirty %v", v, dirty)
		}
	}
	if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET version = $1, dirty = false`, head+1); err != nil {
		t.Fatal(err)
	}
	if err := runWafio(dir, "check"); err == nil || !strings.Contains(err.Error(), "newer than this release") {
		t.Fatalf("check of a newer database: %v", err)
	}
	if _, err := conn.Exec(ctx, `UPDATE schema_migrations SET version = $1`, head); err != nil {
		t.Fatal(err)
	}
}

// TestMigrationsRunAgain: from repairFrom on, a file can run over its own result and a down file over a database
// that never had the migration. The repair of a dirty schema and a try after a lost version write rely on it.
func TestMigrationsRunAgain(t *testing.T) {
	_, dir, conn := migrationDB(t)
	m, err := migrate.New("file://"+dir, os.Getenv("WAFIO_TEST_MIGRATIONS_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	if err := m.Migrate(repairFrom - 1); err != nil {
		t.Fatal(err)
	}
	ups, err := filepath.Glob(filepath.Join(dir, "*.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, up := range ups {
		if filepath.Base(up) < "000129" {
			continue
		}
		down := strings.TrimSuffix(up, ".up.sql") + ".down.sql"
		for _, file := range []string{down, up, up, down, down, up} {
			body, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Exec(context.Background(), string(body)); err != nil {
				t.Fatalf("%s run again: %v", filepath.Base(file), err)
			}
		}
		ran++
	}
	if ran == 0 {
		t.Fatal("no migration was run")
	}
	if err := m.Force(int(repairFrom + ran - 1)); err != nil {
		t.Fatal(err)
	}
}

// A file that ends its own transaction would leave half of itself behind a failure.
func TestMigrationsHaveNoTransactionControl(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	comment := regexp.MustCompile(`--.*`)
	control := regexp.MustCompile(`(?im)(^|;)\s*(begin\s*;|begin\s+transaction|start\s+transaction|commit\b|rollback\b)|\bconcurrently\b`)
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if found := control.Find(comment.ReplaceAll(body, nil)); found != nil {
			t.Errorf("%s: %q", filepath.Base(file), found)
		}
	}
}

func TestMigrateRefusesEmptyFile(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"000001_a.up.sql": "SELECT 1", "000001_a.down.sql": ""} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Refused before the database is asked for, by up, down and check alike.
	_, err := openWaiting("file://"+dir, config.DatabaseConfig{})
	if err == nil || !strings.Contains(err.Error(), "000001_a.down.sql is empty") {
		t.Fatalf("got %v", err)
	}
}

func TestServeSaysWhenTheSchemaIsOld(t *testing.T) {
	_, dir, conn := migrationDB(t)
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up: %v", err)
	}
	head, _ := schemaVersion(t, conn)
	said := func(version int, dirty bool) string {
		t.Helper()
		if _, err := conn.Exec(context.Background(), `UPDATE schema_migrations SET version = $1, dirty = $2`, version, dirty); err != nil {
			t.Fatal(err)
		}
		out := &lockedBuffer{}
		previous := log.Writer()
		log.SetOutput(out)
		defer log.SetOutput(previous)
		warnOldSchema(context.Background(), conn)
		return out.String()
	}
	if got := said(head, false); got != "" {
		t.Fatalf("current schema: %q", got)
	}
	for _, c := range []struct {
		version int
		dirty   bool
		want    string
	}{
		{head - 1, false, fmt.Sprintf("at version %d, this release needs %d", head-1, head)},
		{head, true, fmt.Sprintf("at version %d and marked dirty", head)},
	} {
		if got := said(c.version, c.dirty); !strings.Contains(got, c.want) {
			t.Fatalf("version %d, dirty %v: %q", c.version, c.dirty, got)
		}
	}
	said(head, false)
}
