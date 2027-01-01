package engine

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func fieldRule() TuningRule {
	return TuningRule{
		Target: TuningTarget{Components: []string{"json:/content"}, Match: "exact"},
		Effect: TuningEffect{SkipSemanticInTarget: []string{"cmd", "xss"}},
	}
}

func TestFieldExemptionValidation(t *testing.T) {
	accepted := []string{"json:/content", "json:/posts/*/lexical", "json:/a~1b/~0c", "json:/", "form:content", "multipart:content", "form:a b:c"}
	for _, c := range accepted {
		r := fieldRule()
		r.Target.Components = []string{c}
		r.Engine = "semantic"
		if err := ValidateTuningRule(r); err != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
	refused := []string{"", "request", "args", "content", "query:q", "header:X", "cookie:a", "json:", "json:content", "json:/a~2", "json:/a~",
		"form:", "multipart:", "JSON:/content", "form:a\x00", "form:\xff", "form:" + strings.Repeat("a", 252)}
	for _, c := range refused {
		r := fieldRule()
		r.Target.Components = []string{c}
		if err := ValidateTuningRule(r); err == nil {
			t.Errorf("%q was accepted", c)
		}
	}
	for name, change := range map[string]func(*TuningRule){
		"no component": func(r *TuningRule) { r.Target.Components = nil },
		"nine components": func(r *TuningRule) {
			r.Target.Components = nil
			for i := range 9 {
				r.Target.Components = append(r.Target.Components, "form:f"+strconv.Itoa(i))
			}
		},
		"match prefix":   func(r *TuningRule) { r.Target.Match = "prefix" },
		"engine both":    func(r *TuningRule) { r.Engine = "both" },
		"engine crs":     func(r *TuningRule) { r.Engine = "crs" },
		"all engines":    func(r *TuningRule) { r.Effect.SkipSemanticInTarget = []string{"*"} },
		"unknown engine": func(r *TuningRule) { r.Effect.SkipSemanticInTarget = []string{"nope"} },
		"engine case":    func(r *TuningRule) { r.Effect.SkipSemanticInTarget = []string{"XSS"} },
		"with skip":      func(r *TuningRule) { r.Effect.SkipSemantic = []string{"sql"} },
		"with scan mode": func(r *TuningRule) { r.Effect.ScanMode = "disabled" },
		"with action":    func(r *TuningRule) { r.Effect.Action = "log" },
		"with weaken":    func(r *TuningRule) { r.Effect.Weaken = &TuningWeaken{ScoreMultiplier: 0.5} },
	} {
		r := fieldRule()
		change(&r)
		if err := ValidateTuningRule(r); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Without the new key a target that names a part of the request stays refused.
	r := fieldRule()
	r.Effect = TuningEffect{SkipSemantic: []string{"cmd"}}
	if err := ValidateTuningRule(r); err == nil {
		t.Error("a target with skip_semantic was accepted")
	}
}

func TestFieldExemptionInPathRules(t *testing.T) {
	save := func(tuning string) error {
		return ValidateRulesJSONForSave([]byte(`{"path_exceptions":[{"path":"/wp-json/wp/v2/posts","tuning":` + tuning + `}]}`))
	}
	if err := save(`{"target":{"components":["json:/content"],"match":"exact"},"effect":{"skip_semantic_in_target":["cmd"]}}`); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"effect":{"skip_semantic_in_target":["cmd"]}}`,
		`{"target":{"components":["query:q"]},"effect":{"skip_semantic_in_target":["cmd"]}}`,
		`{"target":{"components":["json:/content"]},"effect":{"skip_semantic_in_target":["cmd"],"skip_semantic":["sql"]}}`,
		`{"target":{"components":["json:/content"]},"effect":{"skip_semantic_in_target":["cmd"],"action":"log"}}`,
		`{"target":{"components":["json:/content"]},"effect":{"skip_semantic":["sql"]}}`,
	} {
		if err := save(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// A stored exemption does not let a later save keep its field as the target of another effect.
func TestFieldExemptionIsNotAStoredTarget(t *testing.T) {
	doc := func(effect string) []byte {
		return []byte(`{"path_exceptions":[{"path":"/a","tuning":{"target":{"components":["json:/content"]},"effect":` + effect + `}}]}`)
	}
	stored := NewStoredConfig(func() []byte { return doc(`{"skip_semantic_in_target":["cmd"]}`) })
	if err := ValidateRulesJSONReplacing(doc(`{"skip_semantic":["cmd"]}`), stored); err == nil {
		t.Error("the field was kept as a target over the whole request")
	}
}

// Every rewrite of a stored effect keeps the key, and the control plane's plan switches nothing off for it.
func TestFieldExemptionIsKept(t *testing.T) {
	const key = `"skip_semantic_in_target":["cmd"]`
	rules, what := NormalizeTuningRules([]byte(`[{"id":"a","target":{"components":["json:/content"]},"effect":{` + key + `,"skip_crs":["1"]}}]`))
	if len(what) == 0 || !strings.Contains(string(rules), key) {
		t.Errorf("tuning rules: %v %s", what, rules)
	}
	doc, what := NormalizeRulesJSON([]byte(`{"path_exceptions":[{"path":"/a","tuning":{"target":{"components":["json:/content"]},"effect":{` + key + `,"skip_crs":["1"]}}}]}`))
	if len(what) == 0 || !strings.Contains(string(doc), key) {
		t.Errorf("rules_json: %v %s", what, doc)
	}
	var effect TuningEffect
	if err := json.Unmarshal([]byte(`{`+key+`}`), &effect); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(effect)
	if string(out) != `{`+key+`}` {
		t.Errorf("round trip: %s", out)
	}
	rule := fieldRule()
	rule.ID, rule.Enabled = "a", true
	plan := ResolveTuningPlan([]TuningRule{rule}, &WAFRuleContext{})
	if plan == nil || plan.SkipSemanticAll || len(plan.SkipSemanticEngines) != 0 {
		t.Errorf("plan: %+v", plan)
	}
}
