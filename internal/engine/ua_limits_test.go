package engine

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func uaDoc(t *testing.T, section, key string, list []string) []byte {
	t.Helper()
	doc, err := json.Marshal(map[string]any{section: map[string]any{key: list}})
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// uaEntries returns n distinct literal entries of size bytes.
func uaEntries(n, size int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%0*d", size, i)
	}
	return out
}

var uaLists = []struct{ section, key string }{
	{"bot_protection", "ua_blocklist"},
	{"bot_protection", "ua_allowlist"},
	{"challenge", "good_bot_allowlist"},
}

func TestUAListCountAndLengthLimits(t *testing.T) {
	for _, l := range uaLists {
		for name, tc := range map[string]struct {
			list []string
			want string
		}{
			// 46 bytes is the longest entry of the built-in list.
			"count at the limit":  {uaEntries(maxUAPatterns, 46), ""},
			"count over":          {uaEntries(maxUAPatterns+1, 4), "max 2000 patterns"},
			"length at the limit": {uaEntries(1, maxUAPatternLen), ""},
			"length over":         {uaEntries(1, maxUAPatternLen+1), l.key + "[0] too long"},
		} {
			err := ValidateRulesJSONForSave(uaDoc(t, l.section, l.key, tc.list))
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%s, %s: got %v, want %q", l.key, name, err, tc.want)
			}
		}
	}
}

func TestUAListProgramLimit(t *testing.T) {
	// Each entry of the challenge list is its own regex, so the sum is exact.
	list := make([]string, 0, maxUAListProgram/1000+1)
	for range maxUAListProgram / 1000 {
		list = append(list, "(?:a{1000})")
	}
	rest := func(n int) []byte {
		return uaDoc(t, "challenge", "good_bot_allowlist", append(list, fmt.Sprintf("(?:a{%d})", n)))
	}
	if err := ValidateRulesJSONForSave(rest(maxUAListProgram % 1000)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := ValidateRulesJSONForSave(rest(maxUAListProgram%1000 + 1)); err == nil {
		t.Error("one over: accepted")
	}

	repeats := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("(?:%d;[0-9]{1000})", i)
		}
		return out
	}
	for _, key := range []string{"ua_blocklist", "ua_allowlist"} {
		if err := ValidateRulesJSONForSave(uaDoc(t, "bot_protection", key, repeats(100))); err != nil {
			t.Errorf("%s, 100 repeats: %v", key, err)
		}
		// Two entries that are no regex alone join into one of 500,000 instructions.
		for name, list := range map[string][]string{
			"200 repeats": repeats(200),
			"split group": {"(?:" + strings.Repeat("a", 500), "){1000}"},
		} {
			doc := uaDoc(t, "bot_protection", key, list)
			var err error
			got := allocatedBytes(func() { err = ValidateRulesJSONForSave(doc) })
			if err == nil || !strings.Contains(err.Error(), "regex too complex") {
				t.Errorf("%s, %s: got %v", key, name, err)
			}
			if got > 8<<20 {
				t.Errorf("%s, %s: allocated %d bytes, the list was compiled", key, name, got)
			}
		}
	}
}

func TestStoredUAListsOverTheLimitsStillLoad(t *testing.T) {
	doc := uaDoc(t, "bot_protection", "ua_blocklist", append(uaEntries(maxUAPatterns+1, 4), strings.Repeat("x", maxUAPatternLen+1)))
	res, err := LoadRuleMapFromJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	if res.BotProtection.uaBlockRegex == nil || !res.BotProtection.uaBlockRegex.MatchString("agent 2000") {
		t.Error("the stored list no longer matches")
	}
	if err := ValidateRulesJSON(doc); err != nil {
		t.Errorf("rollback to a stored list: %v", err)
	}
}

func TestTuningTargetLimits(t *testing.T) {
	rule := func(components []string) TuningRule {
		return TuningRule{ID: "t", Enabled: true, Target: TuningTarget{Components: components, Match: "regex"},
			Effect: TuningEffect{SkipSemantic: []string{"sql"}}}
	}
	path := func(components []string) []byte {
		doc, err := json.Marshal(map[string]any{"path_exceptions": []any{map[string]any{"path": "/a", "tuning": map[string]any{
			"target": map[string]any{"components": components, "match": "regex"},
			"effect": map[string]any{"skip_semantic": []string{"sql"}},
		}}}})
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("query:q%d", i)
		}
		return out
	}
	long := func(n int) []string { return []string{"query:" + strings.Repeat(" ", n-len("query:q")) + "q"} }
	for name, tc := range map[string]struct {
		components []string
		want       string
	}{
		"count at the limit":  {many(maxTuningComponents), ""},
		"count over":          {many(maxTuningComponents + 1), "max 256 components"},
		"length at the limit": {long(MaxValueLen), ""},
		"length over":         {long(MaxValueLen + 1), "components[0] too long"},
	} {
		for side, err := range map[string]error{"rule": ValidateTuningRule(rule(tc.components)), "path": ValidateRulesJSONForSave(path(tc.components))} {
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%s, %s: got %v, want %q", side, name, err, tc.want)
			}
		}
	}

	over := many(maxTuningComponents + 1)
	before := ruleRegexCompiles.Load()
	ruleErr, pathErr := ValidateTuningRule(rule(over)), ValidateRulesJSONForSave(path(over))
	if ruleErr == nil || pathErr == nil || ruleRegexCompiles.Load() != before {
		t.Errorf("refused after %d compiles: %v, %v", ruleRegexCompiles.Load()-before, ruleErr, pathErr)
	}
	if err := ValidateRulesJSON(path(over)); err != nil {
		t.Errorf("rollback to a stored target: %v", err)
	}
}
