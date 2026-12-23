package agentserver

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// A stream marks its agent seen, a host agent its host too: the dashboard shows them online by it.
func TestDBStreamMarksAgentAndHostSeen(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	repo, err := repository.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	host, _, err := repo.Host.Create(ctx, user, project, "edge-host", nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for name, kind := range map[string]string{e2eAgent: "waf", e2eHostAgent: "host"} {
		var id string
		if err := repo.DB.QueryRow(ctx, `INSERT INTO agents(user_id,project_id,name,kind,last_seen)
			VALUES($1,$2,$3,$4,'2000-01-01') RETURNING id::text`, user, project, name, kind).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	if _, err := repo.DB.Exec(ctx, `UPDATE hosts SET last_seen = '2000-01-01' WHERE id = $1`, host.ID); err != nil {
		t.Fatal(err)
	}
	seen := func(table, id string) bool {
		var recent bool
		if err := repo.DB.QueryRow(ctx, `SELECT last_seen > NOW() - INTERVAL '1 minute' FROM `+table+` WHERE id = $1`, id).Scan(&recent); err != nil {
			t.Fatal(err)
		}
		return recent
	}

	env := newE2EEnv(t)
	env.s.Repo.EBPF, env.s.Repo.Host = repo.EBPF, repo.Host
	env.creds.byFP[env.pki.clientFP].ProjectID = project
	env.s.helloValidator = func(_ context.Context, _ string, h *agentv1.Hello) (string, string, string, error) {
		if h.GetAgentName() == e2eHostAgent {
			return "host", ids[e2eHostAgent], host.ID, nil
		}
		return "waf", "", "", nil
	}
	client := env.dial(t, &env.pki.clientCert)
	for _, name := range []string{e2eAgent, e2eHostAgent} {
		st, cancel := openHello(t, client, name)
		defer cancel()
		recvWithin(t, st, 5*time.Second) // Welcome
		waitUntil(t, name+" seen", func() bool { return seen("agents", ids[name]) })
	}
	waitUntil(t, "host seen", func() bool { return seen("hosts", host.ID) })
}
