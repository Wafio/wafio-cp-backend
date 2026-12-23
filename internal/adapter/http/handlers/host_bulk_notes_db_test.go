package handlers

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// olderAgentPusher stands for a connected host agent that lists no feature.
type olderAgentPusher struct{ plainPusher }

func (olderAgentPusher) HostAgentFeature(string, string, string) (bool, bool) { return false, true }

func olderAgentFixture(t *testing.T) (h *HostPolicyHandler, project, user, agentID string) {
	t.Helper()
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
	project, user = dbfixture.SeedProject(t, repo.DB)
	agentID = uuid.NewString()
	if _, err := repo.DB.Exec(ctx, `INSERT INTO agents (id,user_id,project_id,name,kind,host_info,desired_state,last_status_json,last_seen,last_state_at)
		VALUES ($1,$2,$3,'notes','host','{"firewall_features":[]}',
		'{"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow","other_protocols_ingress":"deny"}}',
		'{"ebpf":{"running":true,"coverage_warnings":["from the agent"]},"trace":{"running":true}}', now(), now())`,
		agentID, user, project); err != nil {
		t.Fatal(err)
	}
	return &HostPolicyHandler{Repo: repo, GRPCSrv: olderAgentPusher{}}, project, user, agentID
}

func fullPolicy() hostpolicy.EnforcementPolicy {
	return hostpolicy.EnforcementPolicy{Name: "p", Action: "kill", Enabled: true, MatchComm: "netcat", MatchCommMode: "word",
		EventTypes: []string{"execve"}, EnforcementCoverage: hostpolicy.EnforcementCoverageFull}
}

// A multi-host apply notes full coverage only for a policy it writes, the kept choice included.
func TestDBBulkTraceCoverageNoteFollowsWhatIsWritten(t *testing.T) {
	h, project, user, agentID := olderAgentFixture(t)
	full, unnamed, standard := fullPolicy(), fullPolicy(), fullPolicy()
	unnamed.EnforcementCoverage, standard.EnforcementCoverage = "", hostpolicy.EnforcementCoverageStandard
	target := domain.ApplyTarget{HostID: "h", AgentID: agentID}
	for _, tc := range []struct {
		name            string
		policy          hostpolicy.EnforcementPolicy
		replace, dryRun bool
		want            int
	}{
		{"dry run of a create", full, false, true, 1},
		{"create", full, false, false, 1},
		{"skipped", full, false, false, 0},
		{"replace keeps full", unnamed, true, false, 1},
		{"replace with standard", standard, true, false, 0},
	} {
		r := h.applyTracePoliciesToHost(context.Background(), project, target, "",
			[]hostpolicy.EnforcementPolicy{tc.policy}, tc.replace, tc.dryRun, uuid.NewString(), bulkActor{userID: user}, time.Now())
		if len(r.Warnings) != tc.want {
			t.Errorf("%s: %s %v", tc.name, r.Status, r.Warnings)
		}
	}
}
