package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	"github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source"
	"github.com/jackc/pgx/v5"
	"github.com/spf13/cobra"
	"github.com/wafio/wafio-cp-backend/internal/config"
)

// A statement of a migration waits lockTimeout for a lock and then gives up, so that the sessions queued behind it
// go on. A run tries again, retryPause later, until lockBound has passed since its first lock timeout: long enough
// for a database dump of a month of telemetry, and short enough that a session that will never end is reported
// while the operator is still there.
var (
	lockTimeout = 5 * time.Second
	retryPause  = 5 * time.Second
	lockBound   = 15 * time.Minute
)

// repairFrom is the first migration from which every up file can run again over its own result, so that a dirty
// schema is repaired by running the file once more. TestMigrationsRunAgain holds new files to this.
const repairFrom = 129

// waitDriver is the postgres driver of golang-migrate, which also remembers the version to write back after a lock
// timeout. It runs a file as one query, which PostgreSQL runs as one transaction (no file has its own, see
// TestMigrationsHaveNoTransactionControl), so a file that failed left nothing behind.
type waitDriver struct {
	database.Driver
	conn   *sql.Conn
	before int  // the version before the file that runs now
	undo   *int // the version to write: the file was rolled back, or it ran and was not marked
}

func (d *waitDriver) SetVersion(version int, dirty bool) error {
	// The version table is locked too while a dump reads it. A file may RESET the setting, so set it each time.
	if _, err := d.conn.ExecContext(context.Background(), fmt.Sprintf("SET lock_timeout = %d", lockTimeout.Milliseconds())); err != nil {
		return err
	}
	if dirty {
		current, _, err := d.Version()
		if err != nil {
			return err
		}
		d.before = current
	}
	err := d.Driver.SetVersion(version, dirty)
	if !dirty {
		d.undo = nil
		if err != nil {
			d.undo = &version
		}
	}
	return err
}

func (d *waitDriver) Run(migration io.Reader) error {
	err := d.Driver.Run(migration)
	if lockFailure(err) {
		before := d.before
		d.undo = &before
	}
	return err
}

// lockFailure reports a lock timeout, or a deadlock with a session that reads the tables in another order.
func lockFailure(err error) bool {
	var value database.Error
	var pointer *database.Error
	if errors.As(err, &value) {
		err = value.OrigErr
	} else if errors.As(err, &pointer) {
		err = pointer.OrigErr
	}
	var state interface{ SQLState() string }
	return errors.As(err, &state) && (state.SQLState() == "55P03" || state.SQLState() == "40P01")
}

type waiting struct {
	m       *migrate.Migrate
	d       *waitDriver
	source  source.Driver
	db      *sql.DB
	dsn     string
	backend int       // the server process of the connection that migrates
	since   time.Time // the first lock timeout of this run
}

// refuseEmptyFiles names a migration file with nothing in it, as a copy to a full disk or a power loss leaves it:
// golang-migrate would count it as applied.
func refuseEmptyFiles(sourceURL string) error {
	dir := filepath.FromSlash(strings.TrimPrefix(sourceURL, "file://"))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		if info.Size() == 0 {
			return fmt.Errorf("the migration file %s is empty: put the files of the release back, or run its installer again", filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// warnOldSchema logs one line when the schema is older than the newest migration of this release, or dirty. The
// control plane starts all the same.
func warnOldSchema(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) {
	sourceURL, _, err := migrationsSource()
	if err != nil {
		return // no migrations beside this binary: nothing to compare with
	}
	files, err := source.Open(sourceURL)
	if err != nil {
		return
	}
	defer func() { _ = files.Close() }()
	newest, err := files.First()
	if err != nil {
		return
	}
	for next, err := files.Next(newest); err == nil; next, err = files.Next(newest) {
		newest = next
	}
	var version int64
	var dirty bool
	if err := db.QueryRow(ctx, "SELECT version, dirty FROM schema_migrations").Scan(&version, &dirty); err != nil {
		log.Printf("the version of the database schema cannot be read: %v", err)
		return
	}
	if !dirty && version >= int64(newest) {
		return
	}
	state := ""
	if dirty {
		state = " and marked dirty"
	}
	log.Printf("the database schema is at version %d%s, this release needs %d: run the installer again, or `wafio migrate up`", version, state, newest)
}

func openWaiting(sourceURL string, cfg config.DatabaseConfig) (_ *waiting, err error) {
	if err := refuseEmptyFiles(sourceURL); err != nil {
		return nil, err
	}
	ctx := context.Background()
	w := &waiting{dsn: cfg.DSN()}
	if w.source, err = source.Open(sourceURL); err != nil {
		return nil, err
	}
	if w.db, err = sql.Open("postgres", w.dsn); err != nil {
		return nil, err
	}
	conn, err := w.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	// The name golang-migrate takes from a URL, with its slash: it is part of the key of the lock between two runs.
	driver, err := postgres.WithConnection(ctx, conn, &postgres.Config{DatabaseName: "/" + cfg.Name})
	if err != nil {
		return nil, err
	}
	if err := conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&w.backend); err != nil {
		return nil, err
	}
	w.d = &waitDriver{Driver: driver, conn: conn}
	if w.m, err = migrate.NewWithDatabaseInstance(sourceURL, "postgres", w.d); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *waiting) close() {
	// Shutdown path; nothing left to report.
	_, _ = w.m.Close()
	_ = w.source.Close()
	_ = w.db.Close()
}

// run runs op, a step of w.m that can run again, for as long as another session holds a lock it needs.
func (w *waiting) run(op func() error) error {
	blockers := watchBlockers(w.dsn, w.backend)
	defer blockers.stop()
	for {
		var err error
		if w.d.undo != nil {
			err = w.m.Force(*w.d.undo)
		}
		if err == nil {
			blockers.reset()
			err = op()
		}
		if !lockFailure(err) {
			return err
		}
		if w.since.IsZero() {
			w.since = time.Now()
		}
		// Now, so that the version is not left dirty while this waits.
		if w.d.undo != nil {
			if forceErr := w.m.Force(*w.d.undo); forceErr != nil && !lockFailure(forceErr) {
				return errors.Join(err, forceErr)
			}
		}
		who, pid := blockers.describe()
		version, dirty, versionErr := w.m.Version()
		if versionErr != nil && !errors.Is(versionErr, migrate.ErrNilVersion) {
			return errors.Join(err, versionErr)
		}
		if waited := time.Since(w.since); waited >= lockBound {
			state := fmt.Sprintf("The schema is clean at version %d, and nothing of the blocked migration is in it", version)
			if dirty {
				state = fmt.Sprintf("The schema is marked dirty at version %d, which `wafio migrate up` repairs", version)
			}
			end := "Wait for that session to end"
			if pid != 0 {
				end += fmt.Sprintf(", or end it (SELECT pg_terminate_backend(%d))", pid)
			}
			return fmt.Errorf("the database is still locked after %s, in the way: %s. %s. %s, then run the upgrade again: %w",
				waited.Round(time.Second), who, state, end, err)
		}
		log.Printf("migrate: the database is locked, in the way: %s. The schema is at version %d; trying again (up to %s)", who, version, lockBound)
		time.Sleep(retryPause)
	}
}

// up applies every migration, and first repairs a schema that an interrupted or failed run left dirty.
func (w *waiting) up() error {
	err := w.run(w.m.Up)
	var dirty migrate.ErrDirty
	if !errors.As(err, &dirty) {
		return err
	}
	previous, err := w.repairTarget(dirty.Version)
	if err != nil {
		return err
	}
	log.Printf("migrate: the schema is dirty at version %d, as an interrupted run leaves it: running the migrations from %d again", dirty.Version, dirty.Version)
	w.d.undo = &previous
	return w.run(w.m.Up)
}

// repairTarget is the version to write over a dirty one. Whether the run that left it was going up or down, the
// database is at most one migration away from it, and `up` from the version before brings it to a known state.
func (w *waiting) repairTarget(version int) (int, error) {
	if version >= repairFrom {
		previous, err := w.source.Prev(uint(version))
		if err == nil {
			return int(previous), nil
		}
	}
	return 0, fmt.Errorf("the schema is dirty at version %d, which this release cannot repair (it repairs its own migrations from %d on): "+
		"restore the database from a backup, or run the release that has migration %d and fix it by hand (table schema_migrations)",
		version, repairFrom, version)
}

func runMigrateCheck(*cobra.Command, []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.ValidateDatabase(); err != nil {
		return err
	}
	sourceURL, projectRoot, err := migrationsSource()
	if err != nil {
		return err
	}
	w, err := openWaiting(sourceURL, cfg.Database)
	if err != nil {
		return wrapMigrateErr(err, projectRoot, sourceURL)
	}
	defer w.close()
	version, dirty, err := w.m.Version()
	switch {
	case errors.Is(err, migrate.ErrNilVersion):
		return nil
	case err != nil:
		return err
	case dirty:
		_, err = w.repairTarget(int(version))
		return err
	}
	file, _, err := w.source.ReadUp(version)
	if err != nil {
		return fmt.Errorf("the database is at migration %d, which this release does not have: it is newer than this release", version)
	}
	return file.Close()
}

// blockers follows which sessions hold the lock the migration waits for. Once the wait has ended in a timeout
// the server no longer says, so it asks during the wait.
type blockers struct {
	mu     sync.Mutex
	who    string
	pid    int
	seen   map[int]time.Time
	cancel context.CancelFunc
	done   chan struct{}
}

func watchBlockers(dsn string, backend int) *blockers {
	ctx, cancel := context.WithCancel(context.Background())
	b := &blockers{seen: map[int]time.Time{}, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(b.done)
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return // the line then names nobody
		}
		defer func() { _ = conn.Close(context.Background()) }()
		for ctx.Err() == nil {
			b.look(ctx, conn, backend)
			select {
			case <-ctx.Done():
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()
	return b
}

func (b *blockers) look(ctx context.Context, conn *pgx.Conn, backend int) {
	// The age of the transaction of another account is hidden without pg_read_all_stats.
	rows, err := conn.Query(ctx, `SELECT pid, coalesce(application_name, ''), coalesce(extract(epoch FROM now() - xact_start), 0)::float8
		FROM pg_stat_activity WHERE pid = ANY(pg_blocking_pids($1))`, backend)
	if err != nil {
		return
	}
	defer rows.Close()
	var all []string
	var first, pid int
	var name string
	var age float64
	b.mu.Lock()
	defer b.mu.Unlock()
	for rows.Next() {
		if rows.Scan(&pid, &name, &age) != nil {
			break
		}
		if _, ok := b.seen[pid]; !ok {
			b.seen[pid] = time.Now()
		}
		held := max(time.Duration(age*float64(time.Second)), time.Since(b.seen[pid]))
		all = append(all, fmt.Sprintf("pid %d (application %q, for %s or more)", pid, name, held.Truncate(time.Second)))
		if first == 0 {
			first = pid
		}
	}
	if rows.Err() == nil && len(all) > 0 {
		b.who, b.pid = strings.Join(all, ", "), first
	}
}

// reset forgets the sessions of the try before; how long each was seen stays.
func (b *blockers) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.who, b.pid = "", 0
}

// describe names the sessions that were in the way, and one of their pids (0: none seen).
func (b *blockers) describe() (string, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.who == "" {
		return "a session that could not be named (see pg_stat_activity and pg_prepared_xacts)", 0
	}
	return b.who, b.pid
}

func (b *blockers) stop() {
	b.cancel()
	<-b.done
}
