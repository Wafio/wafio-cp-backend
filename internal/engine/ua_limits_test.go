package engine

import (
	"encoding/json"
	"fmt"
	"slices"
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

// The agent joins the block list and the allow list each into one regex, so an entry that does not
// parse on its own is refused. It compiles the good bot list one entry at a time.
func TestUAListEntriesParseAlone(t *testing.T) {
	for _, entry := range []string{"(?:abc", "abc){2}", "a)|(b"} {
		for _, key := range []string{"ua_blocklist", "ua_allowlist"} {
			err := ValidateRulesJSONForSave(uaDoc(t, "bot_protection", key, []string{"curl", entry}))
			if err == nil || !strings.Contains(err.Error(), "bot_protection."+key+"[1] invalid regex") {
				t.Errorf("%s %q: got %v", key, entry, err)
			}
		}
		if err := ValidateRulesJSONForSave(uaDoc(t, "challenge", "good_bot_allowlist", []string{entry})); err != nil {
			t.Errorf("good bot %q: %v", entry, err)
		}
	}
	// An entry without metacharacters is a literal.
	if err := ValidateRulesJSONForSave(uaDoc(t, "bot_protection", "ua_blocklist", []string{"bot{", "a}b"})); err != nil {
		t.Errorf("literal: %v", err)
	}
}

// The editor saves the built-in lists back with a policy.
func TestSaveTakesTheBuiltInUALists(t *testing.T) {
	doc, err := json.Marshal(map[string]any{
		"bot_protection": map[string]any{"ua_blocklist": DefaultBadBotUABlocklist()},
		"challenge":      map[string]any{"good_bot_allowlist": DefaultGoodBotAllowlist},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRulesJSONForSave(doc); err != nil {
		t.Error(err)
	}
}

// wideClass is a pattern that is costly to compile and fine to parse.
const wideClass = `^[\pL\pN\pM\pS\pP]{990}$`

func TestSaveAndLoadBuildNoRegexp(t *testing.T) {
	entries := slices.Repeat([]string{wideClass}, 131)
	paths := make([]map[string]string, maxPathExceptions)
	for i := range paths {
		paths[i] = map[string]string{"path": wideClass, "match": "regex"}
	}
	doc, err := json.Marshal(map[string]any{
		"challenge": map[string]any{"good_bot_allowlist": entries}, "path_exceptions": paths,
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"save": func() error { return ValidateRulesJSONForSave(doc) },
		"load": func() error { _, err := LoadRuleMapFromJSON(doc); return err },
	} {
		var err error
		got := allocatedBytes(func() { err = run() })
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		// Compiling one of these patterns would be a large part of this.
		if got > 64<<20 {
			t.Errorf("%s: allocated %d bytes, a pattern was compiled", name, got)
		}
	}
}

func TestStoredUAListsOverTheLimitsStillLoad(t *testing.T) {
	list := append(uaEntries(maxUAPatterns+1, 4), strings.Repeat("x", maxUAPatternLen+1), "(?:abc")
	doc := uaDoc(t, "bot_protection", "ua_blocklist", list)
	res, err := LoadRuleMapFromJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.BotProtection.UABlocklist, "(?:abc") {
		t.Error("the stored list lost an entry")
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
		// Only a stored target may name parts of the request, so the next check refuses these.
		"count at the limit":  {many(maxTuningComponents), "covers the whole request"},
		"count over":          {many(maxTuningComponents + 1), "max 256 components"},
		"length at the limit": {long(MaxValueLen), "covers the whole request"},
		"length over":         {long(MaxValueLen + 1), "components[0] too long"},
	} {
		for side, err := range map[string]error{"rule": ValidateTuningRule(rule(tc.components)), "path": ValidateRulesJSONForSave(path(tc.components))} {
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, %s: got %v, want %q", side, name, err, tc.want)
			}
		}
	}

	over := many(maxTuningComponents + 1)
	// The count is checked before any component is parsed.
	over[0] = "query:("
	for side, err := range map[string]error{"rule": ValidateTuningRule(rule(over)), "path": ValidateRulesJSONForSave(path(over))} {
		if err == nil || !strings.Contains(err.Error(), "max 256 components") {
			t.Errorf("%s: got %v", side, err)
		}
	}
	if err := ValidateRulesJSON(path(many(maxTuningComponents + 1))); err != nil {
		t.Errorf("rollback to a stored target: %v", err)
	}
}
