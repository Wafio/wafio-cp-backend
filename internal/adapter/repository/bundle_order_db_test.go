package repository

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Writers that raise the bundles of many agents at the same time lock the rows in one order, so that
// PostgreSQL finds no deadlock between them.
func TestDBBundleWritersAtTheSameTime(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	repo, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	f := &tlsDB{t: t, repo: repo, project: project, user: user}
	list := "order-" + uuid.NewString()
	f.exec(`INSERT INTO agents (id, user_id, project_id, name, kind)
		SELECT gen_random_uuid(), $1, $2, 'order-' || i, 'waf' FROM generate_series(1, 1000) i`, user, project)
	// Every agent serves an application of its own that names a good bot list.
	f.exec(`INSERT INTO apps (project_id, name) SELECT $1, 'own-' || id FROM agents WHERE project_id = $1`, project)
	f.exec(`INSERT INTO waf_agent_apps (agent_id, app_id, mode, enabled)
		SELECT a.id, p.id, 'block', TRUE FROM agents a JOIN apps p ON p.project_id = a.project_id AND p.name = 'own-' || a.id
		WHERE a.project_id = $1`, project)
	f.exec(`INSERT INTO app_configs (app_id, rules_json)
		SELECT id, jsonb_build_object('bot_protection', jsonb_build_object('good_bots', jsonb_build_array(jsonb_build_object('known', $2::text))))
		FROM apps WHERE project_id = $1`, project, list)
	// One more application was on every agent, assigned in the reverse of the order the agents were added.
	moved := f.app("moved", "", 0)
	f.exec(`INSERT INTO waf_agent_apps (agent_id, app_id, mode, enabled)
		SELECT id, $2, 'block', FALSE FROM agents WHERE project_id = $1 ORDER BY ctid DESC`, project, moved)

	var revision int64
	writers := map[string]func() error{
		"project policy": func() error {
			next, err := repo.Project.SaveConfigRevision(ctx, project, user, revision, engine.DefaultRulesJSON(), 2, nil)
			if err == nil {
				revision = next
			}
			return err
		},
		"moved application": func() error { return repo.WAF.ReplaceAssignment(ctx, project, moved, "", "", nil) },
		"good bot list":     func() error { return bumpGoodBotBundles(ctx, repo.DB, []string{list}) },
	}
	// The first writer of a pair runs again and again while the second runs once, so that the two overlap.
	for _, pair := range [][2]string{
		{"project policy", "moved application"},
		{"good bot list", "moved application"},
		{"good bot list", "project policy"},
	} {
		t.Run(pair[0]+" and "+pair[1], func(t *testing.T) {
			deadline := time.Now().Add(30 * time.Second)
			for round := 0; round < 20 && time.Now().Before(deadline) && !t.Failed(); round++ {
				done := make(chan struct{})
				var wg sync.WaitGroup
				wg.Go(func() {
					for {
						if err := writers[pair[0]](); err != nil {
							t.Errorf("round %d, %s: %v", round, pair[0], err)
							return
						}
						select {
						case <-done:
							return
						default:
						}
					}
				})
				if err := writers[pair[1]](); err != nil {
					t.Errorf("round %d, %s: %v", round, pair[1], err)
				}
				close(done)
				wg.Wait()
			}
		})
	}
}
