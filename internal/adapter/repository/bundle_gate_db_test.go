package repository

import (
	"context"
	"errors"
	"maps"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// A save builds the bundles it changes and no others, and needs no place among the nested
// transactions to do so.
func TestDBBundleGateMeasuresTheAgentsItChanged(t *testing.T) {
	r, ctx := auditTestRepo(t)
	project, user, _ := auditTestProject(t, r, ctx)
	f := &tlsDB{t: t, repo: r, project: project, user: user}
	agents := []string{f.agent(nil), f.agent(nil), f.agent(nil)}
	app := f.app("measured", "0.0.0.0", 23001)
	f.assign(agents[0], app)

	var mu sync.Mutex
	measured := map[string]int{}
	r.MeasureBundlesWith(func(_ context.Context, _, agentID string) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		measured[agentID]++
		return 1, nil
	})
	rule := domain.CustomRule{Name: "r", Mode: "gui", Action: "block", Enabled: true, ConditionLogic: "and",
		Conditions: []domain.CustomRuleCondition{{Field: "path", Operator: "contains", Value: "x"}}}

	for range cap(nestedTx) {
		nestedTx <- struct{}{}
	}
	defer func() {
		for range cap(nestedTx) {
			<-nestedTx
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if _, err := r.WafCustomRules.Create(ctx, app, rule); err != nil {
		t.Fatalf("rule of one application while the places are taken: %v", err)
	}
	if want := map[string]int{agents[0]: 1}; !maps.Equal(measured, want) {
		t.Errorf("rule of one application measured %v, want %v", measured, want)
	}
	clear(measured)
	revision, err := r.Project.ConfigRevision(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Project.SaveConfigRevision(ctx, project, user, revision, []byte(`{}`), 2, nil); err != nil {
		t.Fatalf("policy of the project while the places are taken: %v", err)
	}
	if want := map[string]int{agents[0]: 1, agents[1]: 1, agents[2]: 1}; !maps.Equal(measured, want) {
		t.Errorf("policy of the project measured %v, want %v", measured, want)
	}
}

// However many changes to one application come at once, one bundle is built at a time, and those that
// wait leave the connections to everybody else.
func TestDBBundleGateBuildsOneBundleAtATime(t *testing.T) {
	r, ctx := auditTestRepo(t)
	project, user, _ := auditTestProject(t, r, ctx)
	f := &tlsDB{t: t, repo: r, project: project, user: user}
	app := f.app("waiting", "0.0.0.0", 23002)
	f.assign(f.agent(nil), app)
	rule, err := r.WafCustomRules.Create(ctx, app, domain.CustomRule{Name: "r", Mode: "gui", Action: "block", ConditionLogic: "and",
		Conditions: []domain.CustomRuleCondition{{Field: "path", Operator: "contains", Value: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var building, most, inUse atomic.Int32
	r.MeasureBundlesWith(func(context.Context, string, string) (int, error) {
		most.Store(max(most.Load(), building.Add(1)))
		defer building.Add(-1)
		time.Sleep(20 * time.Millisecond)
		inUse.Store(max(inUse.Load(), r.App.pool.Stat().AcquiredConns()))
		return 1, nil
	})
	name := "renamed"
	for what, change := range map[string]func(ctx context.Context) error{
		"a rule that is off": func(ctx context.Context) error {
			_, err := r.WafCustomRules.Update(WithBundleReport(ctx, &BundleReport{}), app, rule.ID, *rule, nil)
			return err
		},
		"the name of the application": func(ctx context.Context) error {
			return r.App.UpdateAtomic(ctx, project, app, AppPatch{Name: &name}, nil)
		},
	} {
		most.Store(0)
		inUse.Store(0)
		errs := make([]error, 40)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { errs[i] = change(ctx) })
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if most.Load() != 1 {
			t.Errorf("%s: %d bundles built at once", what, most.Load())
		}
		// The rule changes may queue on the row of the rule, which takes no bundle and no time.
		if what != "a rule that is off" && inUse.Load() > 2 {
			t.Errorf("%s: %d connections in use", what, inUse.Load())
		}
	}
}
