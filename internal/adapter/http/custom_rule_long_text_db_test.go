package httpadapter

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// The dry run of an app reads long text as the agent of the app does: one that said Hello without
// rule_long_text stops at the request's regex budget.
func TestDBDryRunLongText(t *testing.T) {
	f := newDBFixture(t)
	ctx := context.Background()
	tok := f.tokens["owner"]
	agentID, appID := createTestRoute(t, f, "long-text", 8285, nil)
	appURL := "/api/projects/" + f.project + "/apps/" + appID
	wantStatus(t, "assign", call(t, f.app, http.MethodPut, appURL+"/waf-agent", tok, map[string]any{"agent_id": agentID}), fiber.StatusOK, "")

	// About 200 instructions over 4 KiB is past one request's budget.
	body := map[string]any{"action": "block",
		"conditions":     []any{map[string]any{"field": "uri", "operator": "matches", "value": "a{200}"}},
		"sample_request": map[string]any{"path": "/", "query": strings.Repeat("a", 4096)},
	}
	yes, no := true, false
	for _, tc := range []struct {
		name  string
		reads *bool
		want  bool
	}{{"never said", nil, true}, {"an older agent", &no, false}, {"a current agent", &yes, true}} {
		if err := f.repo.EBPF.UpdateAgentFeatures(ctx, f.project, agentID, nil, nil, nil, nil, tc.reads, true); err != nil {
			t.Fatal(err)
		}
		r := call(t, f.app, http.MethodPost, appURL+"/custom-rules/validate-gui", tok, body)
		wantStatus(t, tc.name, r, fiber.StatusOK, "")
		coverage, _ := r.body["coverage"].([]any)
		if r.body["matched"] != tc.want || slices.Contains(coverage, any("regex_budget")) == tc.want {
			t.Fatalf("%s: matched %v, coverage %v, want matched %v: %s", tc.name, r.body["matched"], coverage, tc.want, r.raw)
		}
	}
}

func TestDBDryRunEachValue(t *testing.T) {
	f := newDBFixture(t)
	ctx := context.Background()
	tok := f.tokens["owner"]
	agentID, appID := createTestRoute(t, f, "each-value-dry", 8286, nil)
	appURL := "/api/projects/" + f.project + "/apps/" + appID
	wantStatus(t, "assign", call(t, f.app, http.MethodPut, appURL+"/waf-agent", tok, map[string]any{"agent_id": agentID}), fiber.StatusOK, "")

	body := map[string]any{"action": "block",
		"conditions":     []any{map[string]any{"field": "query:role", "operator": "matches", "value": "^admin$", "each_value": true}},
		"sample_request": map[string]any{"path": "/", "query": "role=user&role=admin"},
	}
	yes, no := true, false
	for _, tc := range []struct {
		name    string
		applies *bool
		want    bool
	}{{"never said", nil, true}, {"an older agent", &no, false}, {"a current agent", &yes, true}} {
		if err := f.repo.EBPF.UpdateAgentFeatures(ctx, f.project, agentID, nil, nil, nil, tc.applies, nil, true); err != nil {
			t.Fatal(err)
		}
		r := call(t, f.app, http.MethodPost, appURL+"/custom-rules/validate-gui", tok, body)
		wantStatus(t, tc.name, r, fiber.StatusOK, "")
		if r.body["matched"] != tc.want {
			t.Fatalf("%s: matched %v, want %v: %s", tc.name, r.body["matched"], tc.want, r.raw)
		}
	}
}
