package agentserver

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// The choice goes with the trace policies, only to a stream that takes it and only once somebody
// chose. Every other stream gets the bytes it got before.
func TestDBTraceBundleKillBlocking(t *testing.T) {
	s, repo, project, id := choicesAgent(t, appliesNone)
	ctx := context.Background()
	policy := 1
	if _, err := repo.EBPF.UpsertTracePolicy(ctx, &repository.TracePolicyRow{AgentID: id, PolicyID: &policy,
		Name: "p", Enabled: true, EventTypes: []string{"execve"}, MinSeverity: "low", MatchComm: "nc", MatchCommMode: "word",
		Action: "kill"}); err != nil {
		t.Fatal(err)
	}
	rows, err := repo.EBPF.ListTracePoliciesByAgent(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := tracePolicyBundles(rows)
	if err != nil {
		t.Fatal(err)
	}
	before := string(plain)
	_, takes := choicesStream(s, "new", project, id, hostpolicy.KillBlockingFeature)
	_, older := choicesStream(s, "old", project, id)
	push := func(what, want string) {
		t.Helper()
		if !s.pushTracePoliciesOnce(id, project) {
			t.Fatalf("%s: not loaded", what)
		}
		if got := string(nextBundle(t, takes).GetBundleJson()); got != want {
			t.Errorf("%s, stream with the feature: %s", what, got)
		}
		if got := string(nextBundle(t, older).GetBundleJson()); got != before {
			t.Errorf("%s, stream without the feature: %s", what, got)
		}
	}

	push("nobody chose", before)
	for _, step := range []struct {
		on  bool
		key string
	}{{true, `"kill_blocking":true,`}, {false, `"kill_blocking":false,`}} {
		if _, err := repo.EBPF.SetKillBlocking(ctx, project, id, step.on); err != nil {
			t.Fatal(err)
		}
		push(step.key, "{"+step.key+before[1:])
	}

	// A choice that cannot be read sends nothing: a bundle without the key would say nobody chose.
	// false has the push tried again (tracePushRetries).
	s.Repo = brokenAgentReads(t, repo)
	if s.pushTracePoliciesOnce(id, project) {
		t.Error("an unreadable choice counts as loaded")
	}
	select {
	case b := <-takes:
		t.Errorf("sent without the choice: %s", b.GetBundleJson())
	case b := <-older:
		t.Errorf("sent without the choice: %s", b.GetBundleJson())
	default:
	}
}

// brokenAgentReads is repo as seen through a schema whose agents view has no kill_blocking: the
// policies are read, the choice is not.
func brokenAgentReads(t *testing.T, repo *repository.Repository) *repository.Repository {
	t.Helper()
	ctx := context.Background()
	schema := "kill_blocking_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	for _, sql := range []string{"CREATE SCHEMA " + schema, "CREATE VIEW " + schema + ".agents AS SELECT id, deleted_at FROM public.agents"} {
		if _, err := repo.DB.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = repo.DB.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE") })
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return repository.FromPool(pool)
}
