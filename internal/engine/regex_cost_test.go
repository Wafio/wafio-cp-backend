package engine

import (
	"encoding/json"
	"errors"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

// Every way to write a wide range counts, whatever stands around it.
func TestClassCostCountsEveryNotation(t *testing.T) {
	const wide = lastFoldRune - 0x80
	for _, p := range []string{
		`(?i)[\x{41}-\x{1e942}]`,
		"(?i)[A-\U0001e942]",
		`(?i)[\x41-\x{1e942}]`,
		`(?i)[\101-\x{1e942}]`,
		`(?i)[\t-\x{1e942}]`,
		`(?i)[--\x{1e942}]`,
		`(?i)[]-\x{1e942}]`,
		`(?i)[^\x{41}-\x{1e942}]`,
		`(?i:[\x{41}-\x{1e942}])`,
		`(?si)x(?:[\x{41}-\x{1e942}]){3}`,
		`(?i)[\d-\x{41}-\x{1e942}]`,
		`(?i)[[:digit:]\x{41}-\x{1e942}]`,
		`(?i)\Q\x{\E[\x{41}-\x{1e942}]`,
		`[\x{41}-\x{1e942}]`,
	} {
		if _, err := syntax.Parse(p, syntax.Perl); err != nil {
			t.Errorf("%q: %v", p, err)
		}
		if got := classCost(p); got < wide {
			t.Errorf("%q: cost %d, want at least %d", p, got, wide)
		}
	}
	for p, want := range map[string]int{
		`[a-z0-9_-]+`: 26, `/api/v1/foo-bar`: 0, `[\x00-\x40]`: 0, `\\pL`: 0, `a\-z`: 0, `\\d\\w`: 0,
		`\d\s\w[[:alpha:]]`: 4 * namedClassCost, `\D\S\W[[:^digit:]]`: 4 * namedClassCost,
		`\pL\p{Han}\PL\P{^Greek}`: 4 * unicodeClassCost,
	} {
		if got := classCost(p); got != want {
			t.Errorf("%q: cost %d, want %d", p, got, want)
		}
	}
}

func TestClassCostAllowsRealLanguages(t *testing.T) {
	patterns := []string{
		`(?i)^[\x{0600}-\x{06FF}\x{0750}-\x{077F}\x{FB50}-\x{FDFF}\x{FE70}-\x{FEFF} ]+$`, // Arabic
		`(?i)^[а-яё \x{0400}-\x{052F}]+$`,                                                // Cyrillic
		`(?i)[\x{4E00}-\x{9FFF}\x{3400}-\x{4DBF}\x{3040}-\x{30FF}\x{AC00}-\x{D7AF}]+`,    // Chinese, Japanese, Korean
		`(?i)[ก-๙\x{0900}-\x{097F}\x{0590}-\x{05FF}\x{0370}-\x{03FF}]+`,                  // Thai, Hindi, Hebrew, Greek
		`(?i)^[\p{L}\p{M}\p{N} .,'-]+$`,
		`(?i)[^\x{00}-\x{7F}]`,
		`(?i)[\x{80}-\x{10FFFF}]`,
	}
	conds := make([]RuleCondition, len(patterns))
	for i, p := range patterns {
		if _, err := regexProgram(p, MaxRuleRegexProgram); err != nil {
			t.Errorf("%q: %v", p, err)
		}
		conds[i] = RuleCondition{Field: "path", Operator: "matches", Value: p}
	}
	if err := ValidateGUIConditions(conds, "or"); err != nil {
		t.Errorf("all in one rule: %v", err)
	}
}

// A refusal for class cost comes before the parse, which would allocate for every class.
func TestClassCostIsCheckedBeforeParse(t *testing.T) {
	atMax := "[" + strings.Repeat(`\pL`, maxClassCost/unicodeClassCost) + "]"
	if _, err := regexProgram(atMax, MaxRuleRegexProgram); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// 33 ranges of wideRanges pass, 34 do not.
	over, half, third := wideRanges(34), wideRanges(18), wideRanges(16)

	cond := func(v string) RuleCondition { return RuleCondition{Field: "path", Operator: "matches", Value: v} }
	rule := func(match string, comps []string, conds ...RuleCondition) TuningRule {
		return TuningRule{ID: "t", Enabled: true, Scope: TuningScope{Logic: "and", Conditions: conds},
			Target: TuningTarget{Components: comps, Match: match}, Effect: TuningEffect{SkipSemantic: []string{"sql"}}}
	}
	doc := func(v map[string]any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	exception := func(path string, comps ...string) map[string]any {
		e := map[string]any{"path": path, "match": "regex"}
		if len(comps) > 0 {
			e["tuning"] = map[string]any{"target": map[string]any{"components": comps, "match": "regex"},
				"effect": map[string]any{"skip_semantic": []string{"sql"}}}
		}
		return e
	}
	ua := func(n int) []string { return slices.Repeat([]string{wideRanges(6)}, n) }

	for name, tc := range map[string]struct {
		run  func() error
		want string
	}{
		"conditions": {func() error { return ValidateGUIConditions([]RuleCondition{cond(over)}, "and") }, "condition 1"},
		"target":     {func() error { return ValidateTuningRule(rule("regex", []string{"query:" + over})) }, "components[0]"},
		"path": {func() error {
			return ValidateRulesJSONForSave(doc(map[string]any{"path_exceptions": []any{exception("/a", "query:"+over)}}))
		}, "path_exceptions[0].tuning"},
		"user agents": {func() error {
			return ValidateRulesJSONForSave(doc(map[string]any{"bot_protection": map[string]any{
				"ua_blocklist": []string{over}}}))
		}, "bot_protection.ua_blocklist[0]"},
	} {
		var err error
		got := allocatedBytes(func() { err = tc.run() })
		if !errors.Is(err, ErrRuleRegexTooComplex) {
			t.Errorf("%s: got %v", name, err)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v does not name %q", name, err, tc.want)
		}
		if got > 1<<20 {
			t.Errorf("%s: allocated %d bytes, the pattern was parsed", name, got)
		}
	}

	// The sum runs over one rule or document.
	for name, tc := range map[string]struct {
		run  func() error
		want string
	}{
		"conditions": {func() error { return ValidateGUIConditions([]RuleCondition{cond(half), cond(half)}, "and") }, "condition 2"},
		"components": {func() error { return ValidateTuningRule(rule("regex", []string{"query:" + half, "form:" + half})) }, "components[1]"},
		"paths": {func() error {
			return ValidateRulesJSONForSave(doc(map[string]any{"path_exceptions": []any{
				exception(third), exception(third), exception(third)}}))
		}, "path_exceptions[2].path"},
		"path and its target": {func() error {
			return ValidateRulesJSONForSave(doc(map[string]any{"path_exceptions": []any{exception(third, "query:"+half)}}))
		}, "path_exceptions[0].tuning"},
		"user agent lists": {func() error {
			return ValidateRulesJSONForSave(doc(map[string]any{"bot_protection": map[string]any{
				"ua_blocklist": ua(3), "ua_allowlist": ua(3)}}))
		}, "bot_protection.ua_allowlist[2]"},
	} {
		err := tc.run()
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "regexes together span more than 4194304 characters") {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	// Names are not regexes, so they cost nothing.
	named := rule("exact", []string{"query:" + half, "form:" + half})
	if err := ValidateTuningRuleReplacing(named, NewStoredRule(nil, named.Target)); err != nil {
		t.Errorf("exact target: %v", err)
	}
}

// Both checks around Simplify: the first answers before the repetitions are written out, the second
// before the program is built.
func TestBoundedSimplifyChecks(t *testing.T) {
	var err error
	got := allocatedBytes(func() { _, err = regexProgram(strings.Repeat("x{0,1000}", 200), MaxRuleRegexProgram) })
	if !errors.Is(err, ErrRuleRegexTooComplex) || got > 4<<20 {
		t.Errorf("before Simplify: %v, allocated %d bytes", err, got)
	}
	// 130 before Simplify, 260 after it. A built program would report its size instead.
	_, err = regexProgram(strings.Repeat("a*", 130), MaxRuleRegexProgram)
	if err == nil || !strings.Contains(err.Error(), "compiles to more than 256 instructions") {
		t.Errorf("after Simplify: %v", err)
	}
}

func TestRuleErrorsStayShort(t *testing.T) {
	long := strings.Repeat("長", 600)
	for name, c := range map[string]RuleCondition{
		"field":     {Field: long, Operator: "equals"},
		"operator":  {Field: "path", Operator: long},
		"transform": {Field: "path", Operator: "equals", Transforms: []string{long}},
		"regex":     {Field: "path", Operator: "matches", Value: "(" + long},
		"wildcard":  {Field: "path", Operator: "wildcard", Value: "[" + long},
	} {
		// The handler shows at most 300 bytes of an error.
		err := ValidateGUIConditions([]RuleCondition{c}, "and")
		if err == nil || len(err.Error()) > 300 || !strings.HasPrefix(err.Error(), "condition 1: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A listing parses new patterns until its work runs out and keeps what it has found.
func TestResponseParseWork(t *testing.T) {
	first, second := "listingWork1(", "listingWork2("
	work := parseByteCost * len(first)
	if RuleRegexError(first, &work) == "" || work != 0 {
		t.Fatalf("first pattern not checked, %d left", work)
	}
	if msg := RuleRegexError(second, &work); msg != "" {
		t.Errorf("past the work: %q", msg)
	}
	if RuleRegexError(first, &work) == "" {
		t.Error("a remembered verdict needs no work")
	}
	// Any one rule that passes the save limits fits one response.
	if most := maxClassCost + parseByteCost*MaxConditionsPerRule*MaxValueLen; most > ResponseParseWork {
		t.Errorf("a saved rule needs %d, a response has %d", most, ResponseParseWork)
	}
}
