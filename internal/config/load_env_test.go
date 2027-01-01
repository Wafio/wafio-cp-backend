package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// chdirTemp moves the test into an empty directory so Load finds no
// config/config.yaml, and restores the working directory afterwards.
func chdirTemp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

// WAFIO_DATABASE_* must reach Config with no config file at all.
func TestLoadAppliesDatabaseEnvWithoutConfigFile(t *testing.T) {
	chdirTemp(t)
	t.Setenv("WAFIO_DATABASE_NAME", "envdb")
	t.Setenv("WAFIO_DATABASE_USER", "envuser")
	t.Setenv("WAFIO_DATABASE_PASSWORD", "p@ss/w:rd")
	t.Setenv("WAFIO_DATABASE_HOST", "db.internal")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Database.Name != "envdb" || cfg.Database.User != "envuser" || cfg.Database.Password != "p@ss/w:rd" {
		t.Fatalf("database env not applied: name=%q user=%q password set=%v",
			cfg.Database.Name, cfg.Database.User, cfg.Database.Password != "")
	}
	if cfg.Database.Host != "db.internal" {
		t.Fatalf("host = %q", cfg.Database.Host)
	}
	dsn := cfg.Database.DSN()
	if !strings.HasPrefix(dsn, "postgres://envuser:p%40ss%2Fw%3Ard@db.internal:5432/envdb?") {
		t.Fatalf("DSN not escaped as expected: %q", dsn)
	}
	if err := cfg.ValidateDatabase(); err != nil {
		t.Fatalf("ValidateDatabase: %v", err)
	}
}

// Env must also win over a config file that names the same keys, and keys
// the file leaves out must still be read from the environment.
func TestLoadEnvOverridesConfigFile(t *testing.T) {
	dir := chdirTemp(t)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	yaml := "database:\n  name: filedb\n  user: fileuser\nsmtp:\n  host: file.smtp\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WAFIO_DATABASE_NAME", "envdb")
	t.Setenv("WAFIO_DATABASE_PASSWORD", "secret")
	t.Setenv("WAFIO_SMTP_USERNAME", "mailer")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Database.Name != "envdb" {
		t.Fatalf("env did not override file: name=%q", cfg.Database.Name)
	}
	if cfg.Database.User != "fileuser" {
		t.Fatalf("file value lost: user=%q", cfg.Database.User)
	}
	if cfg.Database.Password != "secret" || cfg.SMTP.Username != "mailer" {
		t.Fatalf("env for keys absent from the file not applied")
	}
	if cfg.SMTP.Host != "file.smtp" {
		t.Fatalf("smtp.host = %q", cfg.SMTP.Host)
	}
}

// The agent receive budget defaults to 64 MiB/s per account
// and 128 MiB/s in all, and both are read from the environment.
func TestLoadAgentRecvBudget(t *testing.T) {
	chdirTemp(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if a, total := cfg.Server.AgentRecvLimits(); a != 64<<20 || total != 128<<20 {
		t.Fatalf("defaults = %d, %d bytes/s", a, total)
	}
	t.Setenv("WAFIO_SERVER_AGENT_RECV_ACCOUNT_MIB_PER_SEC", "32")
	t.Setenv("WAFIO_SERVER_AGENT_RECV_TOTAL_MIB_PER_SEC", "256")
	if cfg, err = Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if a, total := cfg.Server.AgentRecvLimits(); a != 32<<20 || total != 256<<20 {
		t.Fatalf("env = %d, %d bytes/s", a, total)
	}
}

// An IPv6 literal host is bracketed; a password is escaped exactly once, so
// it must be stored raw (an already percent-encoded one is escaped again).
func TestDSNIPv6HostAndSingleEscape(t *testing.T) {
	d := DatabaseConfig{Host: "::1", Port: 5433, Name: "db", User: "u", Password: "p%40ss", SSLMode: "disable"}
	if got, want := d.DSN(), "postgres://u:p%2540ss@[::1]:5433/db?sslmode=disable"; got != want {
		t.Fatalf("DSN = %q, want %q", got, want)
	}
	d.Host = "db.internal"
	if got := d.DSN(); !strings.Contains(got, "@db.internal:5433/") {
		t.Fatalf("DSN = %q", got)
	}
}

func TestValidateDatabaseRejectsEmptyName(t *testing.T) {
	chdirTemp(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	cfg.Database.Name = ""
	if err := cfg.ValidateDatabase(); err == nil || !strings.Contains(err.Error(), "database.name") {
		t.Fatalf("expected database.name error, got %v", err)
	}
}

// A config file written for an older release may still set keys that are no longer read; Load
// ignores them.
func TestLoadIgnoresKeysThatAreNoLongerRead(t *testing.T) {
	dir := chdirTemp(t)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	yaml := "server:\n  rate_limit_renew_max: 10\n  rate_limit_renew_expiration_sec: 60\n" +
		"smtp:\n  host: file.smtp\n  otp_expiry_min: 10\n" +
		"mtls:\n  certs_dir: certs\n  cert_validity_days: 30\n" +
		"logs:\n  cache_ttl_sec: 60\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SMTP.Host != "file.smtp" || cfg.MTLS.CertValidityDays != 30 {
		t.Fatalf("keys that are still read were lost: smtp.host=%q mtls.cert_validity_days=%d", cfg.SMTP.Host, cfg.MTLS.CertValidityDays)
	}
}

// A pool of 1 to 6 connections is raised to 7 in memory, and so is 0 where the library's size for it
// is below 7. An empty value stays 20, and min_conns does not end up above the result.
func TestLoadRaisesASmallDatabasePool(t *testing.T) {
	for _, c := range []struct {
		name, max, min   string
		cpus             int
		wantMax, wantMin int
		warning          string
	}{
		{"empty", "", "", 2, 20, 2, ""},
		{"zero on 2 CPUs", "0", "9", 2, 7, 7, "is 0 (4 connections on this server), using 7"},
		{"zero on 6 CPUs", "0", "", 6, 7, 2, "is 0 (6 connections on this server), using 7"},
		{"zero on 7 CPUs", "0", "", 7, 0, 2, ""},
		{"one", "1", "1", 16, 7, 1, "is 1, using 7"},
		{"six", "6", "6", 16, 7, 6, "is 6, using 7"},
		{"seven", "7", "2", 2, 7, 2, ""},
		{"twenty", "20", "2", 2, 20, 2, ""},
		{"min above the result", "3", "9", 16, 7, 7, "is 3, using 7"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := chdirTemp(t)
			file := "database:\n  max_conns: " + c.max + "\n"
			if c.min != "" {
				file += "  min_conns: " + c.min + "\n"
			}
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(file), 0o600); err != nil {
				t.Fatal(err)
			}
			restore := cpus
			cpus = func() int { return c.cpus }
			var logged bytes.Buffer
			log.SetOutput(&logged)
			t.Cleanup(func() { cpus = restore; log.SetOutput(os.Stderr) })
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Database.MaxConns != c.wantMax || cfg.Database.MinConns != c.wantMin {
				t.Fatalf("max_conns %d and min_conns %d, want %d and %d",
					cfg.Database.MaxConns, cfg.Database.MinConns, c.wantMax, c.wantMin)
			}
			warned := strings.Contains(logged.String(), "database.max_conns")
			if warned != (c.warning != "") || !strings.Contains(logged.String(), c.warning) {
				t.Fatalf("log %q, want the warning %q", logged.String(), c.warning)
			}
		})
	}
}
