package httpadapter

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

// A condition's each_value is stored, sent to the agent in the rules bundle and audited. A save without
// the key keeps it, and false removes it. The assignment says whether the agent applies it.
func TestDBCustomRuleEachValue(t *testing.T) {
	f := newDBFixture(t)
	ctx := context.Background()
	tok := f.tokens["owner"]
	agentID, appID := createTestRoute(t, f, "rules-each", 8284, nil)
	appURL := "/api/projects/" + f.project + "/apps/" + appID
	rulesURL := appURL + "/custom-rules"
	rule := func(value string, each any) map[string]any {
		cond := map[string]any{"field": "json", "operator": "contains", "value": value}
		if each != nil {
			cond["each_value"] = each
		}
		return map[string]any{"name": "each", "mode": "gui", "action": "block", "condition_logic": "and", "conditions": []any{cond}}
	}
	// What the agent is sent for the app's GUI rules.
	sent := func() string {
		t.Helper()
		rows, err := f.repo.WafCustomRules.ListGUIRulesRaw(ctx, appID)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(rows)
		return strings.ReplaceAll(string(b), " ", "")
	}
	has := func(what string, want bool) {
		t.Helper()
		if s := sent(); strings.Contains(s, `"each_value":true`) != want || strings.Contains(s, `"each_value":false`) {
			t.Fatalf("%s: each_value in the bundle should be %v: %s", what, want, s)
		}
	}

	r := call(t, f.app, http.MethodPost, rulesURL, tok, rule("a", nil))
	wantStatus(t, "create", r, fiber.StatusCreated, "")
	id, _ := r.body["id"].(string)
	has("created without the key", false)

	save := func(what string, body map[string]any, want bool) {
		t.Helper()
		wantStatus(t, what, call(t, f.app, http.MethodPut, rulesURL+"/"+id, tok, body), fiber.StatusOK, "")
		has(what, want)
	}
	save("turned on", rule("a", true), true)

	// A dry run of a condition without the key reads what a save of it would keep.
	for _, tc := range []struct {
		name, value, ruleID string
		each                any
		want                bool
	}{
		{"as stored", "a", "", nil, true},
		{"edited, the rule named", "b", id, nil, true},
		{"edited, no rule named", "b", "", nil, false},
		{"said off", "a", id, false, false},
	} {
		body := rule(tc.value, tc.each)
		delete(body, "name")
		body["rule_id"] = tc.ruleID
		body["sample_request"] = map[string]any{"path": "/", "content_type": "application/json", "body": `{"k":"` + tc.value + `","k":"y"}`}
		r := call(t, f.app, http.MethodPost, rulesURL+"/validate-gui", tok, body)
		wantStatus(t, tc.name, r, fiber.StatusOK, "")
		if r.body["matched"] != tc.want {
			t.Fatalf("dry run, %s: matched %v, want %v: %s", tc.name, r.body["matched"], tc.want, r.raw)
		}
	}
	save("saved by an editor without the field", rule("a", nil), true)
	save("value edited without the field", rule("b", nil), true)
	save("toggled", map[string]any{"enabled": true}, true)
	if r := call(t, f.app, http.MethodGet, rulesURL, tok, nil); !strings.Contains(r.raw, `"each_value":true`) {
		t.Fatalf("list does not show each_value: %s", r.raw)
	}
	save("turned off", rule("b", false), false)
	wantStatus(t, "not a boolean", call(t, f.app, http.MethodPut, rulesURL+"/"+id, tok, rule("b", "yes")), fiber.StatusBadRequest, "")

	// Create, three saves with the flag on and the save that turned it off carry the two counts.
	var audited int
	if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) FROM agent_audit WHERE project_id = $1 AND action = $2 AND metadata ? 'each_value_after'`,
		f.project, repository.AuditCustomRuleUpdated).Scan(&audited); err != nil || audited != 5 {
		t.Fatalf("audit entries with each_value: %d %v, want 5", audited, err)
	}

	wantStatus(t, "assign", call(t, f.app, http.MethodPut, appURL+"/waf-agent", tok, map[string]any{"agent_id": agentID}), fiber.StatusOK, "")
	for _, support := range []any{nil, false, true} {
		var v *bool
		if b, ok := support.(bool); ok {
			v = &b
		}
		if err := f.repo.EBPF.UpdateAgentFeatures(ctx, f.project, agentID, nil, nil, nil, v, nil, true); err != nil {
			t.Fatal(err)
		}
		r := call(t, f.app, http.MethodGet, appURL+"/waf-agent", tok, nil)
		if got, ok := r.body["rule_each_value"]; !ok || got != support {
			t.Fatalf("rule_each_value = %v, want %v: %s", got, support, r.raw)
		}
	}
}
