package handlers

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

func cond(field, op, value string) domain.CustomRuleCondition {
	return domain.CustomRuleCondition{Field: field, Operator: op, Value: value}
}

func dryRun(t *testing.T, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return doJSON(t, customRulesTestApp(), "POST", "/api/projects/p1/apps/a1/custom-rules/validate-gui", "member", string(raw))
}

func guiDryRun(t *testing.T, sample map[string]any, conds ...domain.CustomRuleCondition) (int, map[string]any) {
	t.Helper()
	return dryRun(t, map[string]any{"action": "block", "conditions": conds, "sample_request": sample})
}

func tuningDryRun(t *testing.T, sample map[string]any, conds ...domain.CustomRuleCondition) (int, map[string]any) {
	t.Helper()
	return dryRun(t, map[string]any{"mode": "tuning", "sample_request": sample, "tuning": domain.CustomRuleTuning{
		Scope:  domain.CustomRuleTuningScope{Logic: "and", Conditions: conds},
		Effect: domain.CustomRuleTuningEffect{SkipSemantic: []string{"sql"}},
	}})
}

func budgetLine(got map[string]any) bool {
	trace, _ := got["trace"].([]any)
	return slices.ContainsFunc(trace, func(line any) bool { return strings.Contains(fmt.Sprint(line), "regex budget") })
}

func TestDryRunConditionCount(t *testing.T) {
	// The largest rule a save accepts is also accepted here.
	conds := slices.Repeat([]domain.CustomRuleCondition{cond("path", "not_equals", strings.Repeat("v", engine.MaxValueLen))}, engine.MaxConditionsPerRule)
	if err := validateCustomRuleBody("gui", "block", "and", conds, "", nil); err != nil {
		t.Fatalf("save: %v", err)
	}
	if status, got := guiDryRun(t, map[string]any{"path": "/a"}, conds...); status != fiber.StatusOK || got["matched"] != true {
		t.Fatalf("at the limit: %d %v", status, got["error"])
	}

	// The count is refused before any condition is looked at.
	over := append([]domain.CustomRuleCondition{cond("path", "no_such_operator", "")}, conds...)
	for name, run := range map[string]func(*testing.T, map[string]any, ...domain.CustomRuleCondition) (int, map[string]any){
		"gui": guiDryRun, "tuning": tuningDryRun,
	} {
		status, got := run(t, nil, over...)
		if status != fiber.StatusBadRequest || got["code"] != "INVALID_RULE" || !strings.Contains(fmt.Sprint(got["error"]), "too many conditions") {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
}

func TestDryRunSampleSize(t *testing.T) {
	fill := func(n int) string { return strings.Repeat("a", n) }
	for name, tc := range map[string]struct {
		sample map[string]any
		ok     bool
	}{
		"body at the limit":    {map[string]any{"body": fill(maxSampleBodyBytes)}, true},
		"body over":            {map[string]any{"body": fill(maxSampleBodyBytes + 1)}, false},
		"query at the limit":   {map[string]any{"query": fill(maxSampleStringBytes)}, true},
		"query over":           {map[string]any{"query": fill(maxSampleStringBytes + 1)}, false},
		"all strings together": {map[string]any{"path": "/", "headers": map[string]any{"h": fill(maxSampleStringBytes / 2)}, "cookies": map[string]any{fill(maxSampleStringBytes / 2): ""}}, false},
		"unknown key":          {map[string]any{"note": fill(maxSampleStringBytes + 1)}, true},
	} {
		for mode, run := range map[string]func(*testing.T, map[string]any, ...domain.CustomRuleCondition) (int, map[string]any){
			"gui": guiDryRun, "tuning": tuningDryRun,
		} {
			status, got := run(t, tc.sample, cond("method", "equals", "GET"))
			if tc.ok && status != fiber.StatusOK {
				t.Errorf("%s, %s: %d %v", name, mode, status, got)
			}
			if !tc.ok && (status != fiber.StatusBadRequest || got["code"] != "INVALID_RULE" || !strings.Contains(fmt.Sprint(got["error"]), "too large")) {
				t.Errorf("%s, %s: %d %v", name, mode, status, got)
			}
		}
	}
}

func TestDryRunNormalRule(t *testing.T) {
	sample := map[string]any{"method": "POST", "path": "/admin/login", "content_type": "application/json", "body": `{"user":{"name":"root"}}`}
	status, got := guiDryRun(t, sample,
		cond("path", "matches", `^/admin/`), cond("json:/user/name", "equals", "root"), cond("body", "contains", "name"))
	if status != fiber.StatusOK || got["matched"] != true || got["action"] != "block" || budgetLine(got) {
		t.Errorf("gui: %d %v", status, got)
	}
	status, got = tuningDryRun(t, sample, cond("path", "starts_with", "/admin"))
	if status != fiber.StatusOK || got["matched"] != true {
		t.Errorf("tuning: %d %v", status, got)
	}
}

// A body condition reads the 4 KiB an agent reads, while body_size counts it all.
func TestDryRunBodyWindow(t *testing.T) {
	for name, tc := range map[string]struct {
		before int
		want   bool
	}{"ends at the window": {ruleBodyWindow - 6, true}, "one byte past it": {ruleBodyWindow - 5, false}} {
		sample := map[string]any{"body": strings.Repeat("a", tc.before) + "needle"}
		if _, got := guiDryRun(t, sample, cond("body", "contains", "needle")); got["matched"] != tc.want {
			t.Errorf("%s: %v", name, got["matched"])
		}
		if _, got := guiDryRun(t, sample, cond("body_size", "num_gt", "4000")); got["matched"] != true {
			t.Errorf("%s: body_size: %v", name, got["matched"])
		}
	}
}

func TestDryRunRegexBudget(t *testing.T) {
	sample := map[string]any{"body": strings.Repeat("a", ruleBodyWindow)}

	// About 200 instructions over 4 KiB is past one request's budget, as on an agent.
	status, got := guiDryRun(t, sample, cond("body", "matches", `a{200}`))
	if status != fiber.StatusOK || got["matched"] != false || !budgetLine(got) {
		t.Errorf("over the budget: %d %v", status, got)
	}

	// About 100 instructions fits once; the tuning plan reads the scope a second time.
	for mode, run := range map[string]func(*testing.T, map[string]any, ...domain.CustomRuleCondition) (int, map[string]any){
		"gui": guiDryRun, "tuning": tuningDryRun,
	} {
		status, got := run(t, sample, cond("body", "matches", `a{100}`))
		if status != fiber.StatusOK || got["matched"] != true || budgetLine(got) {
			t.Errorf("%s: %d %v", mode, status, got)
		}
	}
}

func TestDryRunJSONPastNameBudget(t *testing.T) {
	body := `{"` + strings.Repeat("k", 1000) + `":["needle",` + strings.Repeat("0,", 5000) + `0]}`
	sample := map[string]any{"content_type": "application/json", "body": body}
	if status, got := guiDryRun(t, sample, cond("json", "contains", "needle")); status != fiber.StatusOK || got["matched"] != true {
		t.Errorf("%d %v", status, got)
	}
}
