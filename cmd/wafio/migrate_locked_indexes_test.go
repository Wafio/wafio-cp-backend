package main

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestPerChunkIndexesWait: the index build after the migrations waits for a session that holds the table, leaves the
// index for another run at its bound, and two builds at once, as after a killed run, both end well.
func TestPerChunkIndexesWait(t *testing.T) {
	dsn, dir, conn := migrationDB(t)
	ctx := context.Background()
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up: %v", err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	const index = "waf_decisions_crawler_app_recorded_at"
	valid := func() (ok bool) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT COALESCE((SELECT i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
			WHERE c.relname = $1), false)`, index).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	drop := func() {
		t.Helper()
		if _, err := conn.Exec(ctx, "DROP INDEX IF EXISTS "+index); err != nil {
			t.Fatal(err)
		}
	}
	writer := func() func() {
		t.Helper()
		release, _ := reader(t, u.String(), "users; LOCK TABLE waf_decisions IN ROW EXCLUSIVE MODE")
		return release
	}

	log := fastRetries(t, time.Minute)
	old := indexBound
	t.Cleanup(func() { indexBound = old })

	drop()
	indexBound = time.Second
	release := writer()
	// A build without a bound would wait for ever: end the writer so that the test says so.
	stuck := time.AfterFunc(20*time.Second, release)
	if err := runWafio(dir, "up"); err != nil {
		t.Fatalf("up with a writer that stays: %v", err)
	}
	if !stuck.Stop() || valid() {
		t.Fatal("up waited for the writer")
	}
	release()
	if !strings.Contains(log.String(), `application "nightly-dump"`) || !strings.Contains(log.String(), "Run `wafio migrate up` again") {
		t.Fatalf("no line names the session and the way on:\n%s", log.String())
	}

	indexBound = time.Minute
	drop()
	release = writer()
	time.AfterFunc(3*time.Second, release)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- ensurePerChunkIndexes(ctx, dsn, repairFrom+100) }()
		time.Sleep(300 * time.Millisecond)
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("one of two builds at once: %v", err)
		}
	}
	if !valid() {
		t.Fatal("the index is not there")
	}
}
