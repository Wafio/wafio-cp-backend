package handlers

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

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
	if err := validateCustomRuleBody("gui", "block", "and", conds, "", nil, nil); err != nil {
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

	// About 200 instructions over 4 KiB is past one request's budget. An agent reads on with a lazy DFA,
	// which a pattern with \B that can match no text does not have.
	status, got := guiDryRun(t, sample, cond("body", "matches", `a{200}`))
	if status != fiber.StatusOK || got["matched"] != true || budgetLine(got) || got["uncertain"] != nil {
		t.Errorf("past the budget: %d %v", status, got)
	}
	status, got = guiDryRun(t, sample, cond("body", "matches", `a{200}|^\B$`))
	if status != fiber.StatusOK || got["matched"] != false || !budgetLine(got) {
		t.Errorf("past the budget without a lazy DFA: %d %v", status, got)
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

// Where the agent's lazy DFA may give up on a value, the answer says that it is not certain.
func TestDryRunNotCertain(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	query := make([]byte, 60<<10)
	for i := range query {
		query[i] = "ab"[r.IntN(2)]
	}
	sample := map[string]any{"path": "/", "query": string(query)}
	status, got := guiDryRun(t, sample, cond("uri", "matches", `a[ab]{100}c`))
	trace, _ := got["trace"].([]any)
	if status != fiber.StatusOK || got["uncertain"] != true || len(trace) != 3 ||
		!strings.HasPrefix(fmt.Sprint(trace[0]), "not certain: ") || !strings.HasSuffix(fmt.Sprint(trace[1]), " (not certain)") {
		t.Errorf("many states: %d %v %v", status, got["uncertain"], trace)
	}
	// Few states, the same text: the agent reads it for sure.
	status, got = guiDryRun(t, sample, cond("uri", "matches", `ab{2}a|ba{2}b|abab`))
	if status != fiber.StatusOK || got["matched"] != true || got["uncertain"] != nil || budgetLine(got) {
		t.Errorf("few states: %d %v", status, got)
	}
}

func TestDryRunJSONPastNameBudget(t *testing.T) {
	body := `{"` + strings.Repeat("k", 1000) + `":["needle",` + strings.Repeat("0,", 5000) + `0]}`
	sample := map[string]any{"content_type": "application/json", "body": body}
	if status, got := guiDryRun(t, sample, cond("json", "contains", "needle")); status != fiber.StatusOK || got["matched"] != true {
		t.Errorf("%d %v", status, got)
	}
}

func TestDryRunConditionLogic(t *testing.T) {
	conds := []domain.CustomRuleCondition{cond("path", "equals", "/a"), cond("path", "equals", "/b")}
	sample := map[string]any{"path": "/a"}
	for logic, want := range map[string]bool{"or": true, "OR": true, "and": false, "": false} {
		status, got := dryRun(t, map[string]any{"action": "block", "conditions": conds, "condition_logic": logic, "sample_request": sample})
		if status != fiber.StatusOK || got["matched"] != want {
			t.Errorf("%q: %d %v", logic, status, got)
		}
	}
	for name, body := range map[string]map[string]any{
		"gui": {"action": "block", "conditions": conds, "condition_logic": "xor", "sample_request": sample},
		"tuning": {"mode": "tuning", "sample_request": sample, "tuning": domain.CustomRuleTuning{
			Scope:  domain.CustomRuleTuningScope{Logic: "xor", Conditions: conds},
			Effect: domain.CustomRuleTuningEffect{SkipSemantic: []string{"sql"}},
		}},
	} {
		status, got := dryRun(t, body)
		if status != fiber.StatusBadRequest || !strings.Contains(fmt.Sprint(got["error"]), "invalid condition logic") {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
}

// A dry run costs at most about a second: a rule and its trace together are refused past that, whatever
// the operator. A save is not.
func TestDryRunWork(t *testing.T) {
	// The limit is 1<<27 units. A wildcard costs its length × the text's, and the trace reads it again.
	long := cond("uri", "wildcard", strings.Repeat("z", 1000))
	sample := map[string]any{"path": "/", "query": strings.Repeat("a", maxSampleStringBytes-3)}
	body := map[string]any{"path": "/", "content_type": "application/json",
		"body": `{"a":"` + strings.Repeat("a", 1<<20-10) + `"}`}
	// A program of some 200 instructions over 1 MiB.
	costly := cond("json", "matches", "(?i)[a-z ]{1,100}z1")
	// Half a million values, each held against the patterns of every condition. A pattern is compiled
	// once for a dry run, not once for each value.
	numbers := map[string]any{"path": "/", "content_type": "application/json", "body": `{"a":[` + strings.Repeat("1,", 520_000) + `1]}`}
	each := cond("json", "matches", "zz")
	on := true
	each.EachValue = &on
	for name, run := range map[string]func(*testing.T, map[string]any, ...domain.CustomRuleCondition) (int, map[string]any){
		"gui": guiDryRun, "tuning": tuningDryRun,
	} {
		if status, got := run(t, sample, long); status != fiber.StatusOK {
			t.Errorf("%s under the limit: %d %v", name, status, got)
		}
		for what, refused := range map[string]struct {
			sample map[string]any
			conds  []domain.CustomRuleCondition
		}{
			"two wildcards": {sample, []domain.CustomRuleCondition{long, long}},
			"a regex":       {body, []domain.CustomRuleCondition{costly}},
			"many values":   {numbers, slices.Repeat([]domain.CustomRuleCondition{each}, 64)},
		} {
			start := time.Now()
			status, got := run(t, refused.sample, refused.conds...)
			if status != fiber.StatusBadRequest || got["error"] != engine.ErrDryRunWork.Error() {
				t.Errorf("%s %s: %d %v", name, what, status, got)
			}
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("%s %s took %v", name, what, took)
			}
		}
		// A plain look at a long body is cheap, many times over too.
		many := slices.Repeat([]domain.CustomRuleCondition{cond("json", "contains", "zz")}, 64)
		if status, got := run(t, body, many...); status != fiber.StatusOK {
			t.Errorf("%s 64 plain conditions: %d %v", name, status, got)
		}
	}
	over := []domain.CustomRuleCondition{long, long}
	if err := validateCustomRuleBody("gui", "block", "and", over, "", nil, nil); err != nil {
		t.Errorf("save: %v", err)
	}
}

func TestLongRuleErrorsReachTheClient(t *testing.T) {
	status, got := guiDryRun(t, nil, cond("path", "matches", "("+strings.Repeat("a", engine.MaxValueLen-1)))
	msg := fmt.Sprint(got["error"])
	if status != fiber.StatusBadRequest || !strings.HasPrefix(msg, "condition 1: invalid regex") || !strings.Contains(msg, "missing closing )") {
		t.Errorf("%d %q", status, msg)
	}
}

// A save adds the class cost of a rule's regexes up, as the dry run does.
func TestSaveClassCostCoversTheRule(t *testing.T) {
	heavy := cond("path", "matches", "["+strings.Repeat(`\pL`, 600)+"]")
	if err := validateCustomRuleBody("gui", "block", "and", []domain.CustomRuleCondition{heavy}, "", nil, nil); err != nil {
		t.Fatalf("one: %v", err)
	}
	err := validateCustomRuleBody("gui", "block", "and", []domain.CustomRuleCondition{heavy, heavy}, "", nil, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "condition 2: ") {
		t.Errorf("two: %v", err)
	}
}

// An agent parses the first 64 KiB of a body, so the dry run does.
func TestDryRunParseCut(t *testing.T) {
	long := strings.Repeat("x", engine.MaxBodyParseBytes)
	for field, sample := range map[string]map[string]any{
		"form:a": {"content_type": "application/x-www-form-urlencoded", "body": "a=1&b=" + long},
		"multipart:a": {"content_type": "multipart/form-data; boundary=b", "body": "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n" +
			"--b\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n" + long + "\r\n--b--\r\n"},
	} {
		if status, got := guiDryRun(t, sample, cond(field, "equals", "1")); status != fiber.StatusOK || got["matched"] != true {
			t.Errorf("%s: %d %v", field, status, got)
		}
	}
}

// The reason reaches the client though the value holds text that clientText holds back.
func TestRegexErrorsAreNotReplaced(t *testing.T) {
	target := &domain.CustomRuleTuning{
		Scope:  domain.CustomRuleTuningScope{Logic: "and", Conditions: []domain.CustomRuleCondition{cond("path", "equals", "/")}},
		Target: domain.CustomRuleTuningTarget{Components: []string{"json:/(http://"}, Match: "regex"},
		Effect: domain.CustomRuleTuningEffect{SkipSemantic: []string{"sql"}},
	}
	for name, err := range map[string]error{
		"condition": validateCustomRuleBody("gui", "block", "and", []domain.CustomRuleCondition{cond("path", "matches", "json:(http://")}, "", nil, nil),
		"wildcard":  validateCustomRuleBody("gui", "block", "and", []domain.CustomRuleCondition{cond("path", "wildcard", "json:[http://")}, "", nil, nil),
		"component": validateCustomRuleBody("tuning", "", "", nil, "", target, nil),
		"prefix": validateCustomRuleBody("tuning", "", "", nil, "", &domain.CustomRuleTuning{Scope: target.Scope,
			Target: domain.CustomRuleTuningTarget{Components: []string{"body"}}, Effect: target.Effect}, nil),
		"path": engine.ValidateRulesJSONForSave([]byte(`{"path_exceptions":[{"path":"json:(http://","match":"regex"}]}`)),
	} {
		if err == nil || clientText(err, "replaced") == "replaced" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStoredRuleValuesIgnoreOtherModes(t *testing.T) {
	heavy := cond("path", "matches", "["+strings.Repeat("A-\U0001e942", 34)+"]")
	tuning := &domain.CustomRuleTuning{
		Scope:  domain.CustomRuleTuningScope{Logic: "and", Conditions: []domain.CustomRuleCondition{heavy}},
		Effect: domain.CustomRuleTuningEffect{SkipSemantic: []string{"sql"}},
	}
	conds := []domain.CustomRuleCondition{heavy}
	saveGUI := func(stored domain.CustomRule) error {
		return validateCustomRuleBody("gui", "block", "and", conds, "", nil, storedRuleValues(&stored))
	}
	saveTuning := func(stored domain.CustomRule) error {
		return validateCustomRuleBody("tuning", "", "", nil, "", tuning, storedRuleValues(&stored))
	}
	if err := saveGUI(domain.CustomRule{Mode: "gui", Conditions: conds}); err != nil {
		t.Errorf("gui over gui: %v", err)
	}
	if err := saveTuning(domain.CustomRule{Mode: "tuning", Tuning: tuning}); err != nil {
		t.Errorf("tuning over tuning: %v", err)
	}
	if saveGUI(domain.CustomRule{Mode: "script", Conditions: conds}) == nil {
		t.Error("the conditions of a script rule count as stored")
	}
	if saveGUI(domain.CustomRule{Mode: "tuning", Conditions: conds}) == nil {
		t.Error("the gui conditions of a tuning rule count as stored")
	}
	if saveTuning(domain.CustomRule{Mode: "gui", Tuning: tuning}) == nil {
		t.Error("the tuning of a gui rule counts as stored")
	}
}

// A header carried twice reaches a rule whole with each_value, and the answer names what was not read.
func TestDryRunEachValueAndCoverage(t *testing.T) {
	sample := map[string]any{"headers": map[string]any{"x-a": []any{"x", "admin"}}, "content_type": "application/json", "body": `{"role":`}
	each := cond("header:x-a", "equals", "admin")
	for want, flag := range map[bool]bool{false: false, true: true} {
		each.EachValue = &flag
		if status, got := guiDryRun(t, sample, each); status != fiber.StatusOK || got["matched"] != want || got["coverage"] != nil {
			t.Errorf("each_value %v: %d %v", flag, status, got)
		}
	}
	status, got := guiDryRun(t, sample, cond("json:/role", "equals", "admin"))
	coverage, _ := got["coverage"].([]any)
	if status != fiber.StatusOK || got["matched"] != false || !slices.Equal(coverage, []any{engine.CoverageRuleBodyUnread}) {
		t.Errorf("unread body: %d %v", status, got)
	}
}

// A condition shows the value of a repeated cookie that an agent does: the last.
func TestDryRunShowsTheLastCookie(t *testing.T) {
	sample := map[string]any{"path": "/", "cookies": map[string]any{"c": []any{"x", "admin"}}}
	for value, want := range map[string]bool{"admin": true, "x": false} {
		status, got := guiDryRun(t, sample, cond("cookie:c", "equals", value))
		if status != fiber.StatusOK || got["matched"] != want {
			t.Errorf("cookie equals %s: %d %v, want matched %v", value, status, got, want)
		}
	}
}

// A dry run takes a misspelled name as the agent does, says so, and refuses a name that means nothing.
func TestDryRunMisspelledNames(t *testing.T) {
	sample := map[string]any{"path": "/ok"}
	says := func(got map[string]any, want string) bool {
		trace, _ := got["trace"].([]any)
		return slices.ContainsFunc(trace, func(line any) bool { return strings.Contains(fmt.Sprint(line), want) })
	}
	for _, run := range []func(*testing.T, map[string]any, ...domain.CustomRuleCondition) (int, map[string]any){guiDryRun, tuningDryRun} {
		status, got := run(t, sample, cond("path", "CONTAINS", "/ok"))
		if status != fiber.StatusOK || got["matched"] != false || !says(got, `has no effect: operator spelled "CONTAINS"`) {
			t.Errorf("CONTAINS: %d %v", status, got)
		}
		status, got = run(t, sample, cond("path", "containz", "/ok"))
		if status != fiber.StatusBadRequest {
			t.Errorf("containz: %d %v", status, got)
		}
	}
}
