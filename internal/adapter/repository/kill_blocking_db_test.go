package repository

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Two writes at once: the second one reports what the first one stored, not what it found before.
func TestDBSetKillBlockingReadsAWriteInProgress(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repo, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	project, user := dbfixture.SeedProject(t, repo.DB)
	defer func() { _ = dbfixture.DeleteUser(repo.DB, user) }() // before repo.Close
	agentID := uuid.NewString()
	if _, err := repo.DB.Exec(ctx, `INSERT INTO agents (id,user_id,project_id,name,kind) VALUES ($1,$2,$3,'two-writers','host')`,
		agentID, user, project); err != nil {
		t.Fatal(err)
	}

	first, err := repo.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(ctx) }()
	var backend int
	if err := first.QueryRow(ctx, `UPDATE agents SET kill_blocking = true WHERE id = $1 RETURNING pg_backend_pid()`,
		agentID).Scan(&backend); err != nil {
		t.Fatal(err)
	}

	type result struct {
		old *bool
		err error
	}
	second := make(chan result, 1)
	go func() {
		old, err := repo.EBPF.SetKillBlocking(ctx, project, agentID, false)
		second <- result{old, err}
	}()
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		if err := repo.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`,
			backend).Scan(&waiting); err != nil {
			t.Fatal("the second write never waited on the first:", err)
		}
	}
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-second
	if got.err != nil || got.old == nil || !*got.old {
		t.Fatalf("second write: old %v, %v; want true", got.old, got.err)
	}
}
