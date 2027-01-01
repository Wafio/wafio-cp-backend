package engine

import (
	"strings"
	"testing"
)

// A stored policy keeps both keys, and a document without them gains neither.
func TestStoredPolicyKeepsTheScriptAndRatioKeys(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"path_exceptions":[{"path":"\\.css$","match":"regex","inspection_off":true,"match_script":true}],"semantic_policies":{"on_decompress_limit":"block"}}`: true,
		`{"path_exceptions":[{"path":"\\.css$","match":"regex","inspection_off":true}],"semantic_policies":{}}`:                                                  false,
	} {
		saved, _ := NormalizeRulesJSON([]byte(doc))
		parsed, err := LoadRuleMapFromJSON(saved)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.PathExceptions[0].MatchScript; got != want {
			t.Errorf("match_script = %v, want %v", got, want)
		}
		ratio := ""
		if want {
			ratio = OnUninspectedBlock
		}
		got := ""
		if sp := parsed.SemanticPolicies; sp != nil {
			got = sp.OnDecompressLimit
		}
		if got != ratio {
			t.Errorf("on_decompress_limit = %q, want %q", got, ratio)
		}
		for _, key := range []string{`"match_script"`, `"on_decompress_limit"`} {
			if strings.Contains(string(saved), key) != want {
				t.Errorf("%s in the saved document: %s", key, saved)
			}
		}
	}
}
