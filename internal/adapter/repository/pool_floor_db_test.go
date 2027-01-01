package repository

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Four background jobs hold a connection for their lock and two saves that check what they save hold
// one for their transaction, and each of the six then asks the pool for one more. A pool of six has
// none to give; a pool of seven, the smallest that the configuration leaves, lets all six finish.
func TestDBPoolFloorLetsJobsAndSavesFinish(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	for _, c := range []struct {
		name   string
		conns  int
		wait   time.Duration
		finish bool
	}{
		{"six connections", 6, 5 * time.Second, false},
		{"seven connections", 7, 10 * time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo, err := NewWithPool(context.Background(), dsn, PoolOptions{MaxConns: c.conns})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(repo.Close)
			project, user := dbfixture.SeedProject(t, repo.DB)
			f := &tlsDB{t: t, repo: repo, project: project, user: user}
			apps := []string{f.app("floor", "", 0), f.app("floor", "", 0)}
			for _, app := range apps {
				f.assign(f.agent(nil), app)
			}

			ctx, cancel := context.WithTimeout(context.Background(), c.wait)
			defer cancel()
			var held sync.WaitGroup
			held.Add(6)
			all := make(chan struct{})
			go func() { held.Wait(); close(all) }()
			// holding says that the caller holds its connection and returns when all six do.
			holding := func() error {
				held.Done()
				select {
				case <-all:
					return nil
				case <-ctx.Done():
					return errors.New("the six never held a connection at the same time")
				}
			}
			job := func(lock func(context.Context) (func(), bool, error), next func() error) func() error {
				return func() error {
					release, ok, err := lock(ctx)
					if err != nil || !ok {
						return errors.Join(errors.New("the lock of the job was not taken"), err)
					}
					defer release()
					if err := holding(); err != nil {
						return err
					}
					return next()
				}
			}
			check := func(app string) error {
				if err := holding(); err != nil {
					return err
				}
				_, _, err := repo.WAF.BundleRowForApp(ctx, app, "block")
				return err
			}
			work := map[string]func() error{
				"data retention": job(repo.Storage.TryRetentionLock, func() error {
					_, err := repo.Storage.TableStats(ctx, domain.RetentionTables[0], false)
					return err
				}),
				"rollup": job(repo.WAFRollup.TryRollupLock, func() error {
					_, err := repo.WAFRollup.RollupSettled(ctx)
					return err
				}),
				"good bot lists": job(repo.WAF.TryGoodBotLock, func() error {
					_, err := repo.WAF.KnownGoodBots(ctx)
					return err
				}),
				"certificate expiry": job(repo.TLS.TryExpiryLock, func() error {
					_, err := repo.TLS.ListExpiryCandidates(ctx)
					return err
				}),
				"application save": func() error {
					name := "saved"
					return repo.App.UpdateAtomic(ctx, project, apps[0], AppPatch{Name: &name},
						func(domain.Maintenance, string, string) error { return check(apps[0]) })
				},
				"maintenance save": func() error {
					_, _, err := repo.App.UpdateMaintenance(ctx, project, apps[1],
						func(m domain.Maintenance) (domain.Maintenance, error) { return m, check(apps[1]) })
					return err
				},
			}

			var wg sync.WaitGroup
			var mu sync.Mutex
			failed := map[string]error{}
			for name, run := range work {
				wg.Go(func() {
					if err := run(); err != nil {
						mu.Lock()
						failed[name] = err
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			select {
			case <-all:
			default:
				t.Fatalf("the six never held a connection at the same time: %v", failed)
			}
			if c.finish {
				if len(failed) > 0 {
					t.Fatalf("%d of 6 did not finish: %v", len(failed), failed)
				}
				return
			}
			if len(failed) != 6 || ctx.Err() == nil {
				t.Fatalf("%d of 6 were held up until the deadline, want all: %v", len(failed), failed)
			}
			t.Logf("all six were held up until the deadline: %v", failed)
		})
	}
}
