package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// wideRanges has n ranges of 125186 runes each: 33 are within the class limit, 34 are not.
func wideRanges(n int) string { return "[" + strings.Repeat("A-\U0001e942", n) + "]" }

func numbered(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func rulesDoc(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func storedDoc(t *testing.T, doc map[string]any) *StoredValues {
	t.Helper()
	b := rulesDoc(t, doc)
	return NewStoredConfig(func() []byte { return b })
}

func regexPaths(paths ...string) map[string]any {
	list := make([]any, len(paths))
	for i, p := range paths {
		list[i] = map[string]any{"path": p, "match": "regex"}
	}
	return map[string]any{"path_exceptions": list}
}

func tunedPath(match string, comps ...string) map[string]any {
	return map[string]any{"path_exceptions": []any{map[string]any{"path": "/p", "match": "exact",
		"tuning": map[string]any{"target": map[string]any{"components": comps, "match": match},
			"effect": map[string]any{"skip_semantic": []string{"sql"}}}}}}
}

func uaBlock(entries ...string) map[string]any {
	return map[string]any{"bot_protection": map[string]any{"mode": "log", "ua_blocklist": entries}}
}

func goodBots(entries ...string) map[string]any {
	return map[string]any{"challenge": map[string]any{"good_bot_allowlist": entries}}
}

func TestStoredValuesPassTheNewLimits(t *testing.T) {
	bigProgram := "a{1000}a{1000}a{1000}"
	heavy := wideRanges(34)
	longUA := strings.Repeat("a", maxUAPatternLen+1)
	longComp := "query:" + strings.Repeat("a", MaxValueLen)

	for name, tc := range map[string]struct {
		stored, worse map[string]any // worse is stored with one more bad value
		want          string
	}{
		"path program": {regexPaths(bigProgram), regexPaths(bigProgram, bigProgram+"b"), "path_exceptions[1].path"},
		"path classes": {regexPaths(heavy), regexPaths(heavy, heavy+"x"), "path_exceptions[1].path"},
		"path syntax":  {regexPaths("("), regexPaths("(", "(("), "path_exceptions[1].path invalid regex"},
		"ua count":     {uaBlock(numbered("bot", maxUAPatterns+1)...), uaBlock(numbered("bot", maxUAPatterns+2)...), "bot_protection.ua_blocklist: max"},
		"ua bytes":     {uaBlock("curl", longUA), uaBlock("curl", longUA, longUA+"b"), "bot_protection.ua_blocklist[2] too long"},
		"ua syntax":    {uaBlock("("), uaBlock("(", "["), "bot_protection.ua_blocklist[1] invalid regex"},
		"ua classes":   {uaBlock(heavy), uaBlock(heavy, heavy+"y"), "bot_protection.ua_blocklist[1]"},
		"good bots":    {goodBots(longUA), goodBots(longUA, longUA+"b"), "challenge.good_bot_allowlist[1] too long"},
		"target count": {
			tunedPath("exact", numbered("query:q", maxTuningComponents+1)...),
			tunedPath("exact", numbered("query:q", maxTuningComponents+2)...), "max 256 components"},
		"target bytes": {tunedPath("exact", longComp), tunedPath("exact", longComp, longComp+"b"), "components[1] too long"},
		"target classes": {
			tunedPath("regex", "query:"+heavy), tunedPath("regex", "query:"+heavy, "form:"+heavy), "components[1]"},
	} {
		// An unrelated edit of the stored policy.
		edit := map[string]any{"geo": map[string]any{"block_countries": []string{"ID"}}}
		for k, v := range tc.stored {
			edit[k] = v
		}
		if err := ValidateRulesJSONForSave(rulesDoc(t, edit)); err == nil {
			t.Errorf("%s: a new policy over the limit was accepted", name)
		}
		if err := ValidateRulesJSONReplacing(rulesDoc(t, edit), storedDoc(t, tc.stored)); err != nil {
			t.Errorf("%s: the stored policy was refused: %v", name, err)
		}
		err := ValidateRulesJSONReplacing(rulesDoc(t, tc.worse), storedDoc(t, tc.stored))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s, one more: %v does not name %q", name, err, tc.want)
		}
	}
}

func TestStoredListOverItsLimitMayShrink(t *testing.T) {
	for name, list := range map[string]func(n int) map[string]any{
		"user agents": func(n int) map[string]any { return uaBlock(numbered("bot", n)...) },
		"components":  func(n int) map[string]any { return tunedPath("exact", numbered("query:q", n)...) },
	} {
		const stored = 2500
		for n, ok := range map[int]bool{stored - 1: true, stored: true, stored + 1: false} {
			err := ValidateRulesJSONReplacing(rulesDoc(t, list(n)), storedDoc(t, list(stored)))
			if (err == nil) != ok {
				t.Errorf("%s: %d entries over a stored %d: %v", name, n, stored, err)
			}
		}
	}
}

func TestStoredValuesAreOutsideTheSharedClassSum(t *testing.T) {
	old, added := wideRanges(33), wideRanges(33)+"x"
	doc := rulesDoc(t, regexPaths(old, added))
	if err := ValidateRulesJSONForSave(doc); err == nil {
		t.Error("two new paths at the limit each must exceed the sum")
	}
	if err := ValidateRulesJSONReplacing(doc, storedDoc(t, regexPaths(old))); err != nil {
		t.Errorf("one stored, one new: %v", err)
	}
}

// A component stored as a name is a new value as a regex.
func TestStoredNameIsNotAStoredRegex(t *testing.T) {
	err := ValidateRulesJSONReplacing(rulesDoc(t, tunedPath("regex", "query:(")), storedDoc(t, tunedPath("exact", "query:(")))
	if err == nil || !strings.Contains(err.Error(), "not a valid regex") {
		t.Errorf("got %v", err)
	}
}

func TestStoredConfigIsReadOnlyWhenAsked(t *testing.T) {
	stored := NewStoredConfig(func() []byte {
		t.Error("the stored config was read")
		return nil
	})
	doc := rulesDoc(t, map[string]any{"geo": map[string]any{"block_countries": []string{"ID"}}})
	if err := ValidateRulesJSONReplacing(doc, stored); err != nil {
		t.Fatal(err)
	}
}

func TestStoredRuleValues(t *testing.T) {
	heavy := wideRanges(34)
	cond := func(v string) RuleCondition { return RuleCondition{Field: "path", Operator: "matches", Value: v} }
	stored := func() *StoredValues { return NewStoredRule([]RuleCondition{cond(heavy)}, TuningTarget{}) }

	if err := ValidateGUIConditionsReplacing([]RuleCondition{cond(heavy), cond("abc")}, "and", stored()); err != nil {
		t.Errorf("stored condition: %v", err)
	}
	err := ValidateGUIConditionsReplacing([]RuleCondition{cond(heavy), cond(heavy + "z")}, "and", stored())
	if err == nil || !strings.HasPrefix(err.Error(), "condition 2: ") {
		t.Errorf("one more: %v", err)
	}
	// The agent runs it, so the rule list shows no regex_error.
	work := ResponseParseWork
	if msg := RuleRegexProblem([]RuleCondition{cond(heavy)}, TuningTarget{}, &work); msg != "" {
		t.Errorf("regex_error = %q", msg)
	}

	target := TuningTarget{Components: []string{"query:" + heavy}, Match: "regex"}
	rule := TuningRule{Target: target, Effect: TuningEffect{SkipSemantic: []string{"sql"}},
		Scope: TuningScope{Logic: "and", Conditions: []RuleCondition{cond(heavy)}}}
	if err := ValidateTuningRule(rule); err == nil {
		t.Error("a new tuning rule over the limit was accepted")
	}
	if err := ValidateTuningRuleReplacing(rule, NewStoredRule(rule.Scope.Conditions, target)); err != nil {
		t.Errorf("stored tuning rule: %v", err)
	}
}

// Rollback takes an older document as before: the class limit is on saves only, and what is past
// it is not parsed.
func TestRollbackIgnoresTheClassLimit(t *testing.T) {
	broken := "(" + wideRanges(34)
	paths := make([]string, maxPathExceptions)
	for i := range paths {
		paths[i] = fmt.Sprintf("p%d%s", i, wideRanges(34))
	}
	for name, doc := range map[string]map[string]any{
		"target":      tunedPath("regex", "query:"+wideRanges(34)),
		"broken path": regexPaths(broken),
		"broken part": tunedPath("regex", "query:"+broken),
		"many paths":  regexPaths(paths...),
	} {
		b := rulesDoc(t, doc)
		var err error
		got := allocatedBytes(func() { err = ValidateRulesJSON(b) })
		if err != nil || got > 1<<20 {
			t.Errorf("%s: %v, allocated %d bytes", name, err, got)
		}
	}
	// Within the limit a rollback still checks the syntax.
	if err := ValidateRulesJSON(rulesDoc(t, regexPaths("("))); err == nil {
		t.Error("a broken path was accepted")
	}
	if err := ValidateRulesJSON(rulesDoc(t, tunedPath("regex", "query:("))); err == nil {
		t.Error("a broken component was accepted")
	}
}

func TestStoredPathTargetSurvivesARename(t *testing.T) {
	stored := tunedPath("exact", numbered("query:q", maxTuningComponents+1)...)
	renamed := tunedPath("exact", numbered("query:q", maxTuningComponents+1)...)
	renamed["path_exceptions"].([]any)[0].(map[string]any)["path"] = "/renamed"
	if err := ValidateRulesJSONReplacing(rulesDoc(t, renamed), storedDoc(t, stored)); err != nil {
		t.Error(err)
	}
}

func TestStoredUAEntryIsComparedTrimmed(t *testing.T) {
	long := strings.Repeat("a", maxUAPatternLen+1)
	for name, tc := range map[string]struct{ stored, saved string }{
		"the save trims":    {" " + long + "\n", long},
		"the client padded": {long, " " + long},
	} {
		if err := ValidateRulesJSONReplacing(rulesDoc(t, uaBlock(tc.saved)), storedDoc(t, uaBlock(tc.stored))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The stored path of a prefix rule was never parsed, so as a regex it is a new value.
func TestStoredPrefixPathIsNotAStoredRegex(t *testing.T) {
	heavy := wideRanges(34)
	prefix := map[string]any{"path_exceptions": []any{map[string]any{"path": heavy, "match": "prefix"}}}
	if err := ValidateRulesJSONReplacing(rulesDoc(t, prefix), storedDoc(t, prefix)); err != nil {
		t.Fatalf("as stored: %v", err)
	}
	err := ValidateRulesJSONReplacing(rulesDoc(t, regexPaths(heavy)), storedDoc(t, prefix))
	if err == nil || !strings.Contains(err.Error(), "path_exceptions[0].path") {
		t.Errorf("as a regex: %v", err)
	}
}

func TestStoredContainsValueIsNotAStoredRegex(t *testing.T) {
	heavy := wideRanges(34)
	stored := NewStoredRule([]RuleCondition{{Field: "path", Operator: "contains", Value: heavy}}, TuningTarget{})
	err := ValidateGUIConditionsReplacing([]RuleCondition{{Field: "path", Operator: "matches", Value: heavy}}, "and", stored)
	if err == nil || !strings.HasPrefix(err.Error(), "condition 1: ") {
		t.Errorf("got %v", err)
	}
}

// A rule spells operator and transform names exactly. A save corrects what the stored rule spells otherwise,
// and nothing else.
func TestOperatorAndTransformNamesAreExact(t *testing.T) {
	for _, c := range []RuleCondition{
		{Field: "path", Operator: "CONTAINS", Value: "a"},
		{Field: "path", Operator: "contains ", Value: "a"},
		{Field: "path", Operator: "contains", Value: "a", Transforms: []string{" URL_decode"}},
	} {
		if err := ValidateCondition(c); err == nil {
			t.Errorf("new %q %q accepted", c.Operator, c.Transforms)
		}
		if len(SpellingProblems([]RuleCondition{c})) != 1 {
			t.Errorf("%q %q: problems %q", c.Operator, c.Transforms, SpellingProblems([]RuleCondition{c}))
		}
		var nothing *StoredValues
		if nothing.Operator(c.Operator) != c.Operator {
			t.Errorf("a new %q is corrected", c.Operator)
		}
		stored := NewStoredRule([]RuleCondition{c}, TuningTarget{})
		saved := c
		saved.Operator = stored.Operator(c.Operator)
		saved.Transforms = slices.Clone(c.Transforms)
		for i, name := range saved.Transforms {
			saved.Transforms[i] = stored.Transform(name)
		}
		if err := ValidateGUIConditionsReplacing([]RuleCondition{saved}, "and", stored); err != nil {
			t.Errorf("stored %q %q: %v", c.Operator, c.Transforms, err)
		}
		if problems := SpellingProblems([]RuleCondition{saved}); problems != nil {
			t.Errorf("after the save: %q", problems)
		}
	}
	negated := RuleCondition{Field: "path", Operator: "Contains", Value: "a", Negate: true}
	want := `condition 1 is negated and always holds: operator spelled "Contains", write "contains"`
	if got := SpellingProblems([]RuleCondition{negated}); len(got) != 1 || got[0] != want {
		t.Errorf("negated: %q", got)
	}
}

// A name that no other case or spacing makes a known one is reported too, and the text does not offer a correction.
func TestUnknownNamesAreReported(t *testing.T) {
	conds := []RuleCondition{
		{Field: "path", Operator: "startswith", Value: "a"},
		{Field: "url", Operator: "contains", Value: "a", Transforms: []string{"urldecode"}},
		{Field: "path", Operator: "startswith", Value: "a", Negate: true},
		{Field: "header", Operator: "exists"},
		{Field: "json:user", Operator: "exists"},
		{Field: "query:", Operator: "exists"},
	}
	want := []string{
		`condition 1 has no effect: operator "startswith" is unknown and saving does not correct it`,
		`condition 2 does not depend on the request: field "url" is unknown and saving does not correct it`,
		`condition 2: a transform has no effect: "urldecode" is unknown and saving does not correct it`,
		`condition 3 is negated and always holds: operator "startswith" is unknown and saving does not correct it`,
		`condition 4 does not depend on the request: field "header" is unknown and saving does not correct it`,
		`condition 5 does not depend on the request: field "json:user" reads as empty, a JSON pointer starts with "/"`,
		`condition 6 does not depend on the request: field "query:" is unknown and saving does not correct it`,
	}
	if got := SpellingProblems(conds); !slices.Equal(got, want) {
		t.Errorf("problems %q", got)
	}
	// What the agent reads is not reported, though a new rule may not use every such name.
	for _, field := range []string{"Path", "query", "header:x", "path:x", "json", "json:/a"} {
		if got := SpellingProblems([]RuleCondition{{Field: field, Operator: "equals"}}); got != nil {
			t.Errorf("%q: %q", field, got)
		}
	}
	for _, field := range []string{" path", "path ", " header:x"} {
		if err := ValidateCondition(RuleCondition{Field: field, Operator: "equals", Value: "a"}); err == nil {
			t.Errorf("new %q accepted", field)
		}
	}
}
