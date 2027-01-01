package repository

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Saves that come at the same time raise the bundle generation of their agents through a pool of one
// connection: a bump that held one while it asked for another would wait for ever.
func TestDBBumpBundleForAppAtTheSameTime(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	repo, err := NewWithPool(context.Background(), dsn, PoolOptions{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	f := &tlsDB{t: t, repo: repo, project: project, user: user}
	// An app has one enabled agent, an agent has several apps.
	agents := []string{f.agent(nil), f.agent(nil), f.agent(nil)}
	var apps []string
	before := map[string]int64{}
	for _, agent := range agents {
		for range 2 {
			app := f.app("bump", "", 0)
			f.assign(agent, app)
			apps = append(apps, app)
		}
		before[agent] = f.generation(agent)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	failed := make(chan error, 25*len(apps))
	for range 25 {
		for _, app := range apps {
			wg.Go(func() {
				if err := repo.WAF.BumpBundleForApp(ctx, app); err != nil {
					failed <- err
				}
			})
		}
	}
	wg.Wait()
	if n := len(failed); n > 0 {
		t.Fatalf("%d of %d saves failed, the first: %v", n, 25*len(apps), <-failed)
	}
	for _, agent := range agents {
		if after := f.generation(agent); after <= before[agent] {
			t.Errorf("the generation of an agent went from %d to %d", before[agent], after)
		}
	}
}
