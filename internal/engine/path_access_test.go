package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

// The keys that say how far a path rule reaches, what an encryption failure does and how an IPv6 client is
// counted are saved with their own type only.
func TestSaveChecksTheNewPolicyKeys(t *testing.T) {
	key := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"access keys", `{"path_exceptions":[{"path":"/admin","match":"prefix","block":{},"access_below":true},{"path":"/admin/health","match":"exact","access_open":true}]}`, ""},
		{"access_below as text", `{"path_exceptions":[{"path":"/admin","match":"prefix","block":{},"access_below":"yes"}]}`, "path_exceptions"},
		{"refuse on failure", `{"path_exceptions":[{"path":"/f","match":"prefix","field_rules":[{"field":"pan","source":"any","action":"encrypt_aes","aes_key":"` + key + `","on_failure":"refuse"}]}]}`, ""},
		{"another word", `{"path_exceptions":[{"path":"/f","match":"prefix","field_rules":[{"field":"pan","source":"any","action":"encrypt_aes","aes_key":"` + key + `","on_failure":"block"}]}]}`, "on_failure"},
		{"on a mask rule", `{"path_exceptions":[{"path":"/f","match":"prefix","field_rules":[{"field":"pan","source":"any","action":"mask","on_failure":"refuse"}]}]}`, "on_failure"},
		{"an unknown source", `{"path_exceptions":[{"path":"/f","match":"prefix","field_rules":[{"field":"pan","source":"header","action":"mask"}]}]}`, "source"},
		{"count window at its ends", `{"block_policy":{"enabled":true,"count_window_sec":3600}}`, ""},
		{"count window of 30 days", `{"block_policy":{"enabled":true,"count_window_sec":2592000}}`, ""},
		{"count window off", `{"block_policy":{"enabled":true,"count_window_sec":0}}`, ""},
		{"count window with a fraction", `{"block_policy":{"enabled":true,"count_window_sec":3600.5}}`, "block_policy.count_window_sec must be a whole number"},
		{"IPv6 by network", `{"l7_flood":{"enabled":true,"max_requests":5,"window_sec":60,"ipv6_network":true},"path_exceptions":[{"path":"/l","match":"prefix","rate_limit":{"max_requests":5,"window_sec":60,"ipv6_network":true}}]}`, ""},
		{"an exemption that asks for the script", `{"path_exceptions":[{"path":"\\.css$","match":"regex","inspection_off":true,"match_script":true}]}`, ""},
		{"match_script as text", `{"path_exceptions":[{"path":"\\.css$","match":"regex","inspection_off":true,"match_script":"yes"}]}`, "path_exceptions"},
		{"refuse past the unpacking limits", `{"semantic_policies":{"on_decompress_limit":"block"}}`, ""},
		{"log past the unpacking limits", `{"semantic_policies":{"on_decompress_limit":"log"}}`, ""},
		{"another word past the unpacking limits", `{"semantic_policies":{"on_decompress_limit":"drop"}}`, "semantic_policies.on_decompress_limit"},
	} {
		err := ValidateRulesJSONForSave([]byte(tc.doc))
		if tc.want == "" && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want an error that names %s", tc.name, err, tc.want)
		}
	}
	stored := []byte(`{"path_exceptions":[{"path":"/f","match":"prefix","field_rules":[{"field":"pan","source":"header","action":"mask"}]}]}`)
	if err := ValidateRulesJSONReplacing(stored, NewStoredConfig(func() []byte { return stored })); err != nil {
		t.Errorf("a stored source passes: %v", err)
	}
}

// A project without rules keeps the document it had; only a new project starts with these.
func TestOnlyNewProjectsStartWithTheNewValues(t *testing.T) {
	var fresh, base map[string]map[string]any
	read := func(raw []byte) map[string]map[string]any {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]any{}
		for _, name := range []string{"bot_protection", "l7_flood", "block_policy", "semantic_policies"} {
			section := map[string]any{}
			if err := json.Unmarshal(doc[name], &section); err != nil {
				t.Fatal(err)
			}
			out[name] = section
		}
		return out
	}
	fresh, base = read(NewProjectRulesJSON()), read(DefaultRulesJSON())
	for _, k := range [][2]string{
		{"bot_protection", "header_checks"}, {"bot_protection", "client_hints_check"}, {"bot_protection", "browser_impersonation_check"},
		{"l7_flood", "ipv6_network"}, {"block_policy", "ipv6_network"},
	} {
		if fresh[k[0]][k[1]] != true {
			t.Errorf("a new project has %s.%s = %v, want true", k[0], k[1], fresh[k[0]][k[1]])
		}
		if _, there := base[k[0]][k[1]]; there {
			t.Errorf("the document of a project without rules names %s.%s", k[0], k[1])
		}
	}
	if got := fresh["semantic_policies"]["on_decompress_limit"]; got != "block" {
		t.Errorf("a new project has semantic_policies.on_decompress_limit = %v, want block", got)
	}
	if _, there := base["semantic_policies"]["on_decompress_limit"]; there {
		t.Error("the document of a project without rules names semantic_policies.on_decompress_limit")
	}
	if got := fresh["block_policy"]["count_window_sec"]; got != 86400.0 {
		t.Errorf("a new project has block_policy.count_window_sec = %v, want 86400", got)
	}
	if _, there := base["block_policy"]["count_window_sec"]; there {
		t.Error("the document of a project without rules names block_policy.count_window_sec")
	}
}
