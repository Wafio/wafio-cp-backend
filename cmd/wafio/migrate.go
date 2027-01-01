package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/spf13/cobra"
	"github.com/wafio/wafio-cp-backend/internal/config"
)

var migrationsDir string
var migrateDownSteps int
var migrateDownTo string

var migrateCmd = &cobra.Command{
	Use:   "migrate",
	Short: "Run database migrations",
}

var migrateUpCmd = &cobra.Command{
	Use:   "up",
	Short: "Apply all migrations",
	Args:  cobra.NoArgs,
	RunE:  runMigrateUp,
}

var migrateDownCmd = &cobra.Command{
	Use:   "down",
	Short: "Rollback one migration",
	Args:  cobra.NoArgs,
	RunE:  runMigrateDown,
}

var migrateFreshCmd = &cobra.Command{
	Use:   "fresh",
	Short: "Rollback all migrations then apply all (fresh database)",
	Args:  cobra.NoArgs,
	RunE:  runMigrateFresh,
}

var migrateCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Say whether `migrate up` can start from this database, and change nothing",
	Args:  cobra.NoArgs,
	RunE:  runMigrateCheck,
}

func init() {
	migrateCmd.PersistentFlags().StringVar(&migrationsDir, "migrations", "", "path to migrations directory (default: auto-detect from project root)")
	migrateCmd.AddCommand(migrateUpCmd)
	migrateCmd.AddCommand(migrateCheckCmd)
	migrateCmd.AddCommand(migrateDownCmd)
	migrateDownCmd.Flags().IntVar(&migrateDownSteps, "steps", 1, "number of migrations to roll back (default: one)")
	migrateDownCmd.Flags().StringVar(&migrateDownTo, "to", "", "roll back until the schema is at this version; does nothing when it is there already")
	migrateDownCmd.MarkFlagsMutuallyExclusive("steps", "to")
	migrateCmd.AddCommand(migrateFreshCmd)
}

// findMigrationsDir walks up from cwd until it finds a directory containing "migrations" and "config".
// So you can run "wafio migrate fresh" from project root or any subfolder.
func findMigrationsDir() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := cwd
	for {
		migrationsPath := filepath.Join(dir, "migrations")
		configPath := filepath.Join(dir, "config")
		if fi, err := os.Stat(migrationsPath); err == nil && fi.IsDir() {
			if _, err := os.Stat(configPath); err == nil {
				return migrationsPath, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	// Fallback: migrations in cwd
	fallback := filepath.Join(cwd, "migrations")
	if fi, err := os.Stat(fallback); err == nil && fi.IsDir() {
		return fallback, nil
	}
	return "", errors.New("migrations folder not found (run from project root or a subfolder of it)")
}

// migrationsSource returns the file:// URL for the migrate library and the project root (for Chdir).
// Use absolute path with file:/// (three slashes) so the file driver gets a valid path regardless of cwd.
func migrationsSource() (sourceURL string, projectRoot string, err error) {
	var migrationsPath string
	if migrationsDir != "" {
		if !filepath.IsAbs(migrationsDir) {
			migrationsPath, _ = filepath.Abs(migrationsDir)
		} else {
			migrationsPath = migrationsDir
		}
		if fi, err := os.Stat(migrationsPath); err != nil || !fi.IsDir() {
			return "", "", errors.New("migrations path is not a directory: " + migrationsDir)
		}
		projectRoot = filepath.Dir(migrationsPath)
		abs := filepath.Clean(migrationsPath)
		// file:// + /path (absolute path) = file:///path (three slashes total)
		return "file://" + filepath.ToSlash(abs), projectRoot, nil
	}
	found, err := findMigrationsDir()
	if err != nil {
		return "", "", err
	}
	abs, _ := filepath.Abs(found)
	projectRoot = filepath.Dir(abs)
	return "file://" + filepath.ToSlash(abs), projectRoot, nil
}

func wrapMigrateErr(err error, projectRoot, sourceURL string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "does not exist") || strings.Contains(msg, "no such file") {
		migrationsPath := filepath.Join(projectRoot, "migrations")
		_, statErr := os.Stat(migrationsPath)
		hint := fmt.Sprintf(" (project root: %s, source: %s)", projectRoot, sourceURL)
		if statErr == nil {
			hint = fmt.Sprintf("%s — migrations folder exists. Try: cd %s then ./wafio migrate fresh", hint, projectRoot)
		} else {
			hint = fmt.Sprintf("%s — ensure folder exists: %s", hint, migrationsPath)
		}
		return fmt.Errorf("%v%s", err, hint)
	}
	return err
}

func runMigrateUp(*cobra.Command, []string) error {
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
	if err := w.up(); err != nil && err != migrate.ErrNoChange {
		return err
	}
	if err := ensurePerChunkIndexesAfter(w.m, cfg.Database.DSN()); err != nil {
		return err
	}
	log.Println("migrate up: ok")
	return nil
}

func runMigrateDown(cmd *cobra.Command, _ []string) error {
	byVersion := cmd.Flags().Changed("to")
	var target uint64
	if byVersion {
		var err error
		// Base 10 by hand: file names carry leading zeros, which a numeric flag reads as octal.
		if target, err = strconv.ParseUint(migrateDownTo, 10, 32); err != nil {
			return fmt.Errorf("--to takes the number of a migration, got %q", migrateDownTo)
		}
	} else if migrateDownSteps < 1 {
		return errors.New("steps must be at least 1")
	}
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
	if byVersion {
		if err := w.run(func() error { return rollbackTo(w.m, uint(target)) }); err != nil && err != migrate.ErrNoChange {
			return downErr(err)
		}
		log.Printf("migrate down: the schema is at version %d", target)
		return nil
	}
	if err := rollbackSteps(w.m, w.run, migrateDownSteps); err != nil && err != migrate.ErrNoChange {
		return downErr(err)
	}
	log.Printf("migrate down: rolled back %d migration(s)", migrateDownSteps)
	return nil
}

// downErr adds the way out to the refusal of a dirty schema: only `migrate up` repairs one.
func downErr(err error) error {
	var dirty migrate.ErrDirty
	if errors.As(err, &dirty) {
		return fmt.Errorf("the schema is dirty at version %d, as an interrupted run leaves it: run `wafio migrate up` first, then this command again", dirty.Version)
	}
	return err
}

// rollbackSteps takes back one migration at a time, so that a try that follows a lock timeout knows which step it is at.
func rollbackSteps(m interface {
	Version() (uint, bool, error)
	Steps(int) error
}, run func(func() error) error, steps int) error {
	if steps < 1 {
		return errors.New("steps must be at least 1")
	}
	for range steps {
		before, _, err := m.Version()
		if errors.Is(err, migrate.ErrNilVersion) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := run(func() error {
			// A version that moved means the step is done, though its try ended in an error.
			if now, _, err := m.Version(); errors.Is(err, migrate.ErrNilVersion) || err == nil && now != before {
				return nil
			}
			return m.Steps(-1)
		}); err != nil {
			return err
		}
	}
	return nil
}

// rollbackTo runs down migrations until the schema is at target and never migrates up, so that running it again does no
// harm. golang-migrate refuses a target or a current version that has no file.
func rollbackTo(m *migrate.Migrate, target uint) error {
	current, dirty, err := m.Version()
	switch {
	case errors.Is(err, migrate.ErrNilVersion):
		return fmt.Errorf("the database has no migrations, so it is below version %d", target)
	case err != nil:
		return err
	case dirty:
		return migrate.ErrDirty{Version: int(current)}
	case current < target:
		return fmt.Errorf("the database is at version %d, below %d: --to only rolls back", current, target)
	}
	return m.Migrate(target)
}

func runMigrateFresh(*cobra.Command, []string) error {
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
	m, err := migrate.New(sourceURL, cfg.Database.DSN())
	if err != nil {
		return wrapMigrateErr(err, projectRoot, sourceURL)
	}
	defer func() { _, _ = m.Close() }() // shutdown path; nothing left to report
	for {
		if err := m.Steps(-1); err != nil {
			if err == migrate.ErrNoChange {
				break
			}
			// When no migration is applied, Steps(-1) returns os.ErrNotExist
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return wrapMigrateErr(err, projectRoot, sourceURL)
		}
	}
	log.Println("migrate fresh: rolled back all")
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		return wrapMigrateErr(err, projectRoot, sourceURL)
	}
	if err := ensurePerChunkIndexesAfter(m, cfg.Database.DSN()); err != nil {
		return err
	}
	log.Println("migrate fresh: up ok")
	return nil
}
