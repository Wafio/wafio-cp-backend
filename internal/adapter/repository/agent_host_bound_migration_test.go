package repository

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
)

// Migration 000148 (TEST_DB_URL): the agent of an enrolled credential is bound to its host, any other
// row is not known, and down and up again end in the same.
func TestDBAgentHostBoundMigration(t *testing.T) {
	pool := traceSeedTestPool(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE IF NOT EXISTS mtls_credentials(project_id uuid, host_id uuid, agent_kind text, agent_name text);
		DROP TABLE IF EXISTS agents CASCADE;
		CREATE TABLE agents(project_id uuid, host_id uuid, kind text, name text, deleted_at timestamptz)`)
	project, host, other := uuid.NewString(), uuid.NewString(), uuid.NewString()
	exec(`INSERT INTO mtls_credentials VALUES($1,$2,'waf','a@waf'),($1,$2,'host','a@ebpf'),($1,NULL,NULL,NULL),($1,$2,'waf','moved')`, project, host)
	exec(`INSERT INTO agents VALUES($1,$2,'waf','a@waf'),($1,$2,'host','a@ebpf'),($1,$2,'host','a@waf'),($1,$2,'waf','linked'),
		($1,NULL,'waf','free'),($1,$3,'waf','moved'),($4,$2,'waf','a@waf')`, project, host, other, uuid.NewString())
	for _, direction := range []string{"up", "up", "down", "down", "up"} {
		sql, err := os.ReadFile("../../../migrations/000148_agent_host_bound." + direction + ".sql")
		if err != nil {
			t.Fatal(err)
		}
		exec(string(sql))
		if direction == "down" {
			continue
		}
		var got string
		if err := pool.QueryRow(ctx, `SELECT string_agg(kind || ' ' || name, ', ' ORDER BY name) || ' of ' || count(*) FILTER (WHERE host_bound IS NOT NULL)
			FROM agents WHERE host_bound`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := "host a@ebpf, waf a@waf of 2"; got != want {
			t.Fatalf("bound after %s: %s, want %s", direction, got, want)
		}
	}
}
