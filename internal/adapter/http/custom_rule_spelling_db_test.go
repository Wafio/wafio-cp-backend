package httpadapter

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// A stored rule with a name that has no effect says so, and an update that makes it work says what it
// changed, in the answer and in the audit entry.
func TestDBCustomRuleSpelling(t *testing.T) {
	f := newDBFixture(t)
	ctx := context.Background()
	tok := f.tokens["owner"]
	_, appID := createTestRoute(t, f, "rules-spelling", 8391, nil)
	rulesURL := "/api/projects/" + f.project + "/apps/" + appID + "/custom-rules"
	rule := func(operator, transform string) map[string]any {
		cond := map[string]any{"field": "path", "operator": operator, "value": "/x", "transforms": []any{transform}}
		return map[string]any{"name": "spelled", "mode": "gui", "action": "block", "condition_logic": "and", "conditions": []any{cond}}
	}
	r := call(t, f.app, http.MethodPost, rulesURL, tok, rule("contains", "lowercase"))
	wantStatus(t, "create", r, fiber.StatusCreated, "")
	id, _ := r.body["id"].(string)

	// As an earlier release stored it.
	misspell := func() {
		t.Helper()
		_, err := f.repo.WafCustomRules.Update(ctx, appID, id, domain.CustomRule{
			Name: "spelled", Mode: "gui", Action: "block", Enabled: true, ConditionLogic: "and",
			Conditions: []domain.CustomRuleCondition{
				{Field: "path", Operator: "CONTAINS", Value: "/x", Transforms: []string{" Lowercase"}},
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	const corrected = `operator "CONTAINS" is now "contains"; transform " Lowercase" is now "lowercase"`
	update := func(what string, body map[string]any, wantCorrected string, wantError bool) {
		t.Helper()
		r := call(t, f.app, http.MethodPut, rulesURL+"/"+id, tok, body)
		wantStatus(t, what, r, fiber.StatusOK, "")
		said, _ := r.body["spelling_corrected"].(string)
		problem, _ := r.body["spelling_error"].(string)
		if said != wantCorrected || (problem != "") != wantError {
			t.Fatalf("%s: spelling_corrected %q, spelling_error %q", what, said, problem)
		}
	}

	misspell()
	if r := call(t, f.app, http.MethodGet, rulesURL, tok, nil); !strings.Contains(r.raw, `"spelling_error":"condition 1`) {
		t.Fatalf("list does not say what has no effect: %s", r.raw)
	}
	update("toggled", map[string]any{"enabled": false}, "", true)
	update("saved as stored", rule("CONTAINS", " Lowercase"), corrected, false)
	update("saved again", rule("contains", "lowercase"), "", false)
	misspell()
	update("saved by an editor that shows the meant names", rule("contains", "lowercase"), corrected, false)
	misspell()
	update("patched with its conditions", map[string]any{"conditions": rule("CONTAINS", " Lowercase")["conditions"]}, corrected, false)
	misspell()
	update("patched in its logic only", map[string]any{"condition_logic": "or"}, corrected, false)

	var audited int
	if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) FROM agent_audit WHERE project_id = $1 AND action = $2 AND metadata->>'spelling_corrected' = $3`,
		f.project, repository.AuditCustomRuleUpdated, corrected).Scan(&audited); err != nil || audited != 4 {
		t.Fatalf("audit entries that name what was corrected: %d %v, want 4", audited, err)
	}
}
