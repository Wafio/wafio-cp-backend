package httpadapter

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

// A tuning rule that exempts one field is saved, listed, dry run and refused when it is wider than the
// contract allows. A decision's fields come back from both readers, and stay absent when the agent sent none.
func TestDBExemptionForAField(t *testing.T) {
	c := newCapsFixture(t)
	ctx := context.Background()
	tok := c.tokens["owner"]
	rulesURL := "/api/projects/" + c.project + "/apps/" + c.appID + "/custom-rules"
	tuning := map[string]any{
		"scope":  map[string]any{"logic": "and", "conditions": []any{map[string]any{"field": "path", "operator": "equals", "value": "/wp-json/wp/v2/posts/12"}}},
		"target": map[string]any{"components": []any{"json:/content"}, "match": "exact"},
		"effect": map[string]any{"skip_semantic_in_target": []any{"cmd", "xss"}},
	}
	wantStatus(t, "exemption", call(t, c.app, "POST", rulesURL, tok, tuningRuleBody("field", true, tuning)), fiber.StatusCreated, "")
	listed, _ := json.Marshal(call(t, c.app, "GET", rulesURL, tok, nil).body)
	if !strings.Contains(string(listed), `"skip_semantic_in_target":["cmd","xss"]`) {
		t.Errorf("the saved rule lost the key: %s", listed)
	}
	sent, err := c.repo.WafCustomRules.ListTuningRulesRaw(ctx, c.appID)
	if err != nil || len(sent) != 1 || !strings.Contains(string(sent[0]), "skip_semantic_in_target") {
		t.Errorf("bundle rule: %v %s", err, sent)
	}
	dry := call(t, c.app, "POST", rulesURL+"/validate-gui", tok, map[string]any{
		"mode": "tuning", "tuning": tuning, "sample_request": map[string]any{"path": "/wp-json/wp/v2/posts/12"},
	})
	if dry.status != fiber.StatusOK || dry.body["matched"] != true {
		t.Errorf("dry run: %d %s", dry.status, dry.raw)
	}
	wider := map[string]any{"target": tuning["target"], "effect": map[string]any{"skip_semantic_in_target": []any{"cmd"}, "skip_semantic": []any{"*"}}}
	wantStatus(t, "wider than a field", call(t, c.app, "POST", rulesURL, tok, tuningRuleBody("wider", true, wider)), fiber.StatusBadRequest, "")
	// A saved exemption cannot be turned into an effect over the whole request that still names the field.
	rules, _ := call(t, c.app, "GET", rulesURL, tok, nil).body["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("rules: %v", rules)
	}
	saved, _ := rules[0].(map[string]any)
	id, _ := saved["id"].(string)
	whole := map[string]any{"target": tuning["target"], "effect": map[string]any{"skip_semantic": []any{"cmd"}}}
	wantStatus(t, "widened", call(t, c.app, "PUT", rulesURL+"/"+id, tok, tuningRuleBody("field", true, whole)), fiber.StatusBadRequest, "")

	if err := c.repo.WAF.InsertDecisions(ctx, []repository.WAFDecision{
		{ProjectID: c.project, AgentID: c.agentID, AppID: c.appID, Action: "block", URI: "/with-field", EventTime: time.Now().UTC(),
			TuningComponents: []string{"form:<script>alert(1)</script>"}, TuningEngines: []string{"xss"}},
		{ProjectID: c.project, AgentID: c.agentID, AppID: c.appID, Action: "block", URI: "/without", EventTime: time.Now().UTC(),
			TuningComponents: []string{}, TuningEngines: []string{}},
	}); err != nil {
		t.Fatal(err)
	}
	var empty int
	if err := c.repo.DB.QueryRow(ctx, `SELECT count(*) FROM waf_decisions WHERE agent_id = $1 AND uri = '/without'
		AND tuning_components IS NULL AND tuning_engines IS NULL`, c.agentID).Scan(&empty); err != nil || empty != 1 {
		t.Errorf("empty lists are stored NULL: %d %v", empty, err)
	}
	for _, url := range []string{
		"/api/projects/" + c.project + "/waf-events/recent?limit=50",
		"/api/projects/" + c.project + "/apps/" + c.appID + "/waf/decisions",
	} {
		r := call(t, c.app, "GET", url, tok, nil)
		list, _ := r.body["decisions"].([]any)
		byURI := map[any]map[string]any{}
		for _, e := range list {
			row, _ := e.(map[string]any)
			byURI[row["uri"]] = row
		}
		got, _ := json.Marshal([]any{byURI["/with-field"]["tuning_components"], byURI["/with-field"]["tuning_engines"]})
		var want any
		_ = json.Unmarshal([]byte(`[["form:<script>alert(1)</script>"],["xss"]]`), &want)
		if w, _ := json.Marshal(want); string(w) != string(got) {
			t.Errorf("%s: %d %s", url, r.status, got)
		}
		without := byURI["/without"]
		if without == nil || without["tuning_components"] != nil || without["tuning_engines"] != nil {
			t.Errorf("%s: a decision without fields: %v", url, without)
		}
	}
}
