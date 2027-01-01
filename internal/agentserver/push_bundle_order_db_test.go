package agentserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// ruleAgent is a connected WAF agent that keeps the names of the rules in the last bundle it was sent.
type ruleAgent struct {
	mu    sync.Mutex
	rules []string
	gen   int64
}

func (a *ruleAgent) take(m *agentv1.ServerMessage) error {
	if m.GetBundle() == nil {
		return nil
	}
	var bundle struct {
		Apps []struct {
			Rules []struct{ Name string } `json:"custom_gui_rules"`
		}
	}
	if err := json.Unmarshal(m.GetBundle().GetBundleJson(), &bundle); err != nil {
		return err
	}
	names := []string{}
	for _, app := range bundle.Apps {
		for _, r := range app.Rules {
			names = append(names, r.Name)
		}
	}
	slices.Sort(names)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rules, a.gen = names, m.GetBundle().GetGeneration()
	return nil
}

func (a *ruleAgent) has() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rules
}

func (f *tlsDB) connectReader(a *dbAgent) *ruleAgent {
	seen := &ruleAgent{}
	f.s.registerStream(&streamHandle{
		projectID: f.project, credentialID: "cred-" + a.id, agentName: a.name, agentKind: "waf", agentID: a.id, send: seen.take,
	})
	return seen
}

// Eight rules made, renamed and removed at the same time, by callers that each push as the API does:
// what the agent ends with is what the database holds. The rules are long, so that a bundle that still
// has them takes longer to send than one read later without them.
func TestDBAgentEndsWithTheRulesOfTheDatabase(t *testing.T) {
	f := newTLSDB(t)
	ctx := context.Background()
	a := f.boundAgent("edge-order@waf")
	app := f.app(a.id)
	agent := f.connectReader(a)
	stored := func() []string {
		rows, err := f.repo.DB.Query(ctx, `SELECT name FROM waf_custom_rules WHERE app_id = $1`, app)
		if err != nil {
			t.Fatal(err)
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(names)
		return names
	}
	wrong := 0
	const rounds = 25
	for round := range rounds {
		for _, step := range []string{
			`INSERT INTO waf_custom_rules (app_id, name, mode, action, enabled, condition_logic, conditions)
			 VALUES ($1, $2, 'gui', 'block', true, 'and', jsonb_build_array(jsonb_build_object('field', 'path', 'operator', 'equals', 'value', repeat('x', 100000))))`,
			`UPDATE waf_custom_rules SET name = $2 || '-new' WHERE app_id = $1 AND name = $2`,
			`DELETE FROM waf_custom_rules WHERE app_id = $1 AND name = $2 || '-new'`,
		} {
			var saves, pushes sync.WaitGroup
			for i := range 8 {
				saves.Go(func() {
					if _, err := f.repo.DB.Exec(ctx, step, app, fmt.Sprintf("r%d-%d", round, i)); err != nil {
						t.Error(err)
						return
					}
					if err := f.repo.WAF.BumpBundleForApp(ctx, app); err != nil {
						t.Error(err)
					}
					pushes.Go(func() { f.s.PushBundleToProject(f.project) })
				})
			}
			saves.Wait()
			pushes.Wait()
			if got, want := agent.has(), stored(); !slices.Equal(got, want) {
				wrong++
				t.Logf("round %d: the agent has %v, the database %v", round, got, want)
				f.s.PushBundleToProject(f.project)
			}
		}
	}
	if wrong > 0 {
		t.Errorf("the agent ended with other rules than the database %d times in %d rounds of 3 changes", wrong, rounds)
	}
}

// A change saved while a bundle is read may be missing from it, so the bundle must not carry the
// generation of that change.
func TestDBBundleReadDuringAChangeIsTheOlderOne(t *testing.T) {
	f := newTLSDB(t)
	ctx := context.Background()
	a := f.boundAgent("edge-old@waf")
	app := f.app(a.id)
	_, before, err := f.s.BundleLoader.LoadBundle(ctx, f.project, a.name)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.repo.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The bundle's read of the rules waits here.
	if _, err := tx.Exec(ctx, `LOCK TABLE waf_custom_rules IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	got := make(chan int64, 1)
	go func() {
		_, gen, err := f.s.BundleLoader.LoadBundle(ctx, f.project, a.name)
		if err != nil {
			t.Error(err)
		}
		got <- gen
	}()
	waitUntil(t, "the read of the rules waits", func() bool {
		var waiting bool
		err := f.repo.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
			WHERE c.relname = 'waf_custom_rules' AND NOT l.granted)`).Scan(&waiting)
		return err == nil && waiting
	})
	if err := f.repo.WAF.BumpBundleForApp(ctx, app); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if gen := <-got; gen != before {
		t.Errorf("a bundle read before the change says generation %d, want %d", gen, before)
	}
}

// A bundle is not sent without the parts that could not be read.
func TestDBBundleThatCannotBeReadIsAnError(t *testing.T) {
	f := newTLSDB(t)
	a := f.boundAgent("edge-error@waf")
	f.app(a.id)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if raw, _, err := f.s.BundleLoader.LoadBundle(ctx, f.project, a.name); err == nil {
		t.Errorf("a bundle came of a read that failed: %s", raw)
	}
	if raw, gen, err := f.s.BundleLoader.LoadBundle(context.Background(), f.project, "not-registered"); err != nil || gen != 0 || len(raw) == 0 {
		t.Errorf("an agent that is not registered: %s, generation %d, %v", raw, gen, err)
	}
}

// failingBundles cannot be read the first times.
type failingBundles struct{ left atomic.Int64 }

func (b *failingBundles) LoadBundle(context.Context, string, string) ([]byte, int64, error) {
	if b.left.Add(-1) >= 0 {
		return nil, 0, errors.New("no connection")
	}
	return []byte(`{}`), 1, nil
}

// A push that could not read the settings, the first of a connection too, is tried again without
// another save, and ends when no agent is left to wait for it.
func TestBundlePushIsTriedAgain(t *testing.T) {
	for _, start := range []struct {
		name string
		by   func(*Server, *streamHandle)
	}{
		{"push", func(s *Server, _ *streamHandle) { go s.PushBundleToProject("p1") }},
		{"connect", func(s *Server, h *streamHandle) { s.sendInitialBundle(context.Background(), h, 1) }},
	} {
		t.Run(start.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				loader := &failingBundles{}
				loader.left.Store(3)
				var sent atomic.Int64
				h := &streamHandle{credentialID: "c", projectID: "p1", agentName: "a", agentKind: "waf",
					send: func(*agentv1.ServerMessage) error { sent.Add(1); return nil }}
				s := &Server{streams: map[string]*streamHandle{}, BundleLoader: loader}
				s.registerStream(h)
				start.by(s, h)
				time.Sleep(time.Minute)
				if sent.Load() != 1 {
					t.Errorf("%d bundles sent, want 1", sent.Load())
				}
				loader.left.Store(1 << 40)
				go s.PushBundleToProject("p1")
				time.Sleep(time.Second)
				s.unregisterStream(h)
				time.Sleep(2 * time.Minute)
				s.bundlePush.mu.Lock()
				defer s.bundlePush.mu.Unlock()
				if n := len(s.bundlePush.agents); n != 0 {
					t.Errorf("%d pushes still wait for an agent that left", n)
				}
			})
		})
	}
}
