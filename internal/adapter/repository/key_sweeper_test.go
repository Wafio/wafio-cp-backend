package repository

import (
	"context"
	"testing"
)

type fakeSweeperDeps struct{ incidentRuns int }

func (*fakeSweeperDeps) PurgeExpiredPrevKeys(context.Context) (int64, error) { return 0, nil }
func (*fakeSweeperDeps) MarkOfflineStale(context.Context) (int64, error)     { return 0, nil }
func (f *fakeSweeperDeps) ResolveStaleIncidents(context.Context) (int64, error) {
	f.incidentRuns++
	return 0, nil
}

func TestKeySweeperResolvesStaleIncidents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the first sweep runs before the loop looks at ctx
	deps := &fakeSweeperDeps{}
	RunKeySweeper(ctx, deps)
	if deps.incidentRuns != 1 {
		t.Fatalf("incident runs = %d, want 1", deps.incidentRuns)
	}
}
