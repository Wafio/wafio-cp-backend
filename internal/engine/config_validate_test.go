package engine

import (
	"strings"
	"testing"
)

// Every check of the load result reports the same message the dashboard shows.
func TestValidateRulesJSONMessages(t *testing.T) {
	aes := strings.Repeat("a", 64)
	for _, tc := range []struct{ name, doc, want string }{
		{"log above max", `{"thresholds":{"block":9999,"log":10000}}`, "thresholds.log must be 0–9999"},
		{"block above max", `{"thresholds":{"block":10000,"log":1}}`, "thresholds.block must be 0–9999"},
		{"log above block", `{"thresholds":{"block":50,"log":60}}`, "thresholds.log must not be greater than thresholds.block"},
		{"block count", `{"block_policy":{"block_after_n_blocks":1000}}`, "block_policy.block_after_n_blocks must be 1–999"},
		{"block duration", `{"block_policy":{"block_duration_sec":604801}}`, "block_policy.block_duration_sec must be 1–604800 (max 7 days)"},
		{"count window short", `{"block_policy":{"count_window_sec":3599}}`, "block_policy.count_window_sec must be 0 or 3600–2592000"},
		{"count window long", `{"block_policy":{"count_window_sec":2592001}}`, "block_policy.count_window_sec must be 0 or 3600–2592000"},
		{"count window negative", `{"block_policy":{"count_window_sec":-1}}`, "block_policy.count_window_sec must be 0 or 3600–2592000"},
		{"block target", `{"block_policy":{"target":"moon"}}`, "block_policy.target must be waf or kernel"},
		{"block key", `{"block_policy":{"key_fields":["cookie"]}}`, `block_policy.key_fields: field not supported: "cookie"`},
		{"category score", `{"categories":{"XSS":{"base_score":1000}}}`, "categories.XSS.base_score must be 0–999"},
		{"category sensitivity", `{"categories":{"XSS":{"sensitivity":4}}}`, "categories.XSS.sensitivity must be 1–3"},
		{"category confidence", `{"categories":{"XSS":{"confidence":1.5}}}`, "categories.XSS.confidence must be 0–1"},
		{"request body", `{"request_body_limit":"2G"}`, "request_body_limit max 1G"},
		{"in memory body", `{"request_body_in_memory_limit":"2G"}`, "request_body_in_memory_limit max 1G"},
		{"response body", `{"response_body_limit":"2G"}`, "response_body_limit max 1G"},
		{"bot mode", `{"bot_protection":{"mode":"loud"}}`, "bot_protection.mode must be one of: off, log, block, score"},
		{"bot score", `{"bot_protection":{"base_score":1000}}`, "bot_protection.base_score must be 0–999"},
		{"geo block country", `{"geo":{"block_countries":["XYZ"]}}`, `geo.block_countries: invalid country code (ISO 3166-1 alpha-2): "XYZ"`},
		{"geo allow country", `{"geo":{"allow_countries":["x"]}}`, `geo.allow_countries: invalid country code (ISO 3166-1 alpha-2): "x"`},
		{"geo block ip", `{"geo":{"block_ips":["nope"]}}`, `geo.block_ips: not a valid IP or CIDR: "nope"`},
		{"geo allow ip", `{"geo":{"allow_ips":["nope"]}}`, `geo.allow_ips: not a valid IP or CIDR: "nope"`},
		{"flood requests", `{"l7_flood":{"enabled":true,"max_requests":0,"window_sec":60}}`, "l7_flood.max_requests must be 1–100000"},
		{"flood window", `{"l7_flood":{"enabled":true,"max_requests":5,"window_sec":86401}}`, "l7_flood.window_sec must be 1–86400 (max 24 hours)"},
		{"flood key", `{"l7_flood":{"enabled":true,"max_requests":5,"window_sec":60,"key_fields":["cookie"]}}`, `l7_flood.key_fields: field not supported: "cookie"`},
		{"siem url", `{"siem":{"webhook_url":"ftp://x"}}`, "siem.webhook_url must be a valid URL (http or https)"},
		{"content scan mode", `{"content_scan":{"enabled":true,"mode":"loud"}}`, "content_scan.mode must be block, log or disabled"},
		{"content scan size", `{"content_scan":{"enabled":true,"max_scan_size_bytes":-1}}`, "content_scan.max_scan_size_bytes must be between 0 and 104857600"},
		{"too many paths", `{"path_exceptions":[` + strings.TrimSuffix(strings.Repeat(`{"path":"/a"},`, 51), ",") + `]}`, "path_exceptions: max 50 exceptions allowed (got 51)"},
		{"empty path", `{"path_exceptions":[{"path":""}]}`, "path_exceptions[0].path must not be empty"},
		{"long path", `{"path_exceptions":[{"path":"` + strings.Repeat("a", 501) + `"}]}`, "path_exceptions[0].path too long (max 500 bytes)"},
		{"bad regex", `{"path_exceptions":[{"path":"(","match":"regex"}]}`, "path_exceptions[0].path invalid regex:"},
		{"bad match", `{"path_exceptions":[{"path":"/a","match":"glob"}]}`, `path_exceptions[0].match must be 'prefix', 'exact', or 'regex' (got "glob")`},
		{"ip rules mode", `{"path_exceptions":[{"path":"/a","ip_rules":{"mode":"x","ips":["1.1.1.1"]}}]}`, "path_exceptions[0].ip_rules.mode must be 'allowlist' or 'blocklist'"},
		{"ip rules empty", `{"path_exceptions":[{"path":"/a","ip_rules":{"mode":"allowlist"}}]}`, "path_exceptions[0].ip_rules.ips must not be empty when ip_rules is set"},
		{"block status", `{"path_exceptions":[{"path":"/a","block":{"status":200}}]}`, "path_exceptions[0].block.status must be 400..599 (default 403)"},
		{"block message", `{"path_exceptions":[{"path":"/a","block":{"message":"` + strings.Repeat("m", 201) + `"}}]}`, "path_exceptions[0].block.message too long (max 200 bytes)"},
		{"rate requests", `{"path_exceptions":[{"path":"/a","rate_limit":{"max_requests":0,"window_sec":1}}]}`, "path_exceptions[0].rate_limit.max_requests must be 1..1000000"},
		{"rate window", `{"path_exceptions":[{"path":"/a","rate_limit":{"max_requests":1,"window_sec":0}}]}`, "path_exceptions[0].rate_limit.window_sec must be 1..86400"},
		{"body size", `{"path_exceptions":[{"path":"/a","body_size_limit":-1}]}`, "path_exceptions[0].body_size_limit must be >= 0"},
		{"login attempts", `{"path_exceptions":[{"path":"/a","login_protection":{"enabled":true,"window_sec":5}}]}`, "path_exceptions[0].login_protection.max_attempts must be > 0"},
		{"login window", `{"path_exceptions":[{"path":"/a","login_protection":{"enabled":true,"max_attempts":5}}]}`, "path_exceptions[0].login_protection.window_sec must be > 0"},
		{"field empty", `{"path_exceptions":[{"path":"/a","field_rules":[{"field":"","action":"mask"}]}]}`, "path_exceptions[0].field_rules[0].field must not be empty"},
		{"field action", `{"path_exceptions":[{"path":"/a","field_rules":[{"field":"f","action":"hash"}]}]}`, "path_exceptions[0].field_rules[0].action must be 'mask', 'encrypt_aes', or 'decrypt_aes'"},
		{"field key", `{"path_exceptions":[{"path":"/a","field_rules":[{"field":"f","action":"encrypt_aes","aes_key":"short"}]}]}`, "path_exceptions[0].field_rules[0].aes_key must be 64 hex chars (AES-256)"},
		{"response key", `{"path_exceptions":[{"path":"/a","response_decrypt_aes":"short"}]}`, "path_exceptions[0].response_decrypt_aes must be 64 hex chars (AES-256)"},
		{"response field empty", `{"path_exceptions":[{"path":"/a","response_field_rules":[{"field":"","action":"decrypt_aes","aes_key":"` + aes + `"}]}]}`, "path_exceptions[0].response_field_rules[0].field must not be empty"},
		{"response field action", `{"path_exceptions":[{"path":"/a","response_field_rules":[{"field":"f","action":"mask","aes_key":"` + aes + `"}]}]}`, "path_exceptions[0].response_field_rules[0].action must be 'decrypt_aes'"},
		{"response field key", `{"path_exceptions":[{"path":"/a","response_field_rules":[{"field":"f","action":"decrypt_aes","aes_key":"x"}]}]}`, "path_exceptions[0].response_field_rules[0].aes_key must be 64 hex chars (AES-256)"},
		{"semantic override", `{"path_exceptions":[{"path":"/a","semantic_override":{"sql":{"block_threshold":101}}}]}`, "path_exceptions[0]: semantic_policies.sql.block_threshold must be 0–100"},
		{"semantic base score", `{"semantic_policies":{"ldap":{"base_score":10000}}}`, "semantic_policies.ldap.base_score must be 0–9999"},
		{"semantic soft above block", `{"semantic_policies":{"sql":{"block_threshold":2,"soft_threshold":3}}}`, "semantic_policies.sql.soft_threshold must not exceed block_threshold"},
		{"body limit format", `{"request_body_limit":"lots"}`, ""},
	} {
		err := ValidateRulesJSON([]byte(tc.doc))
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: no error", tc.name)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
}

func TestValidateRulesJSONAcceptsAGoodDocument(t *testing.T) {
	doc := `{"thresholds":{"block":150,"log":80},"block_policy":{"enabled":true,"block_after_n_blocks":5,"block_duration_sec":3600,"key_fields":["remote_addr","header:X-Id"]},
		"geo":{"block_countries":["RU"," "],"block_ips":["1.2.3.4","10.0.0.0/8"]},"l7_flood":{"enabled":true,"max_requests":100,"window_sec":60},
		"siem":{"webhook_url":"https://siem.example/in"},"bot_protection":{"mode":"block","base_score":100},"content_scan":{"enabled":true,"mode":"log"},
		"request_body_limit":"5M","path_exceptions":[{"path":"/api","ip_rules":{"mode":"allowlist","ips":["1.1.1.1"]},"rate_limit":{"max_requests":10,"window_sec":1},
		"login_protection":{"enabled":true,"max_attempts":3,"window_sec":60},"block":{"status":418,"message":"no"}}]}`
	if err := ValidateRulesJSON([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRulesJSON(nil); err != nil {
		t.Errorf("an empty document is accepted: %v", err)
	}
}

func TestUnknownCountryChoice(t *testing.T) {
	res, err := LoadRuleMapFromJSON(DefaultRulesJSON())
	if err != nil || res.Geo == nil || !res.Geo.BlockUnknownCountry {
		t.Fatalf("new project: %+v, %v", res.Geo, err)
	}
	old, err := LoadRuleMapFromJSON([]byte(`{"geo":{"allow_countries":["ID"]}}`))
	if err != nil || old.Geo.BlockUnknownCountry {
		t.Fatalf("stored policy: %+v, %v", old.Geo, err)
	}
	err = ValidateRulesJSONForSave([]byte(`{"geo":{"block_unknown_country":"yes"}}`))
	if err == nil || !strings.Contains(err.Error(), "block_unknown_country must be true or false") {
		t.Fatalf("got %v", err)
	}
}

// refusedOnlyWhenChanged expects a save to refuse the path exception when it is new, and to take it
// when the stored config holds it. A stored document loads either way.
func refusedOnlyWhenChanged(t *testing.T, exception, want string) {
	t.Helper()
	doc := []byte(`{"path_exceptions":[` + exception + `]}`)
	if err := ValidateRulesJSONForSave(doc); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: new: got %v, want %q", exception, err, want)
	}
	stored := NewStoredConfig(func() []byte { return doc })
	if err := ValidateRulesJSONReplacing(doc, stored); err != nil {
		t.Errorf("%s: stored: %v", exception, err)
	}
	if err := ValidateRulesJSON(doc); err != nil {
		t.Errorf("%s: load: %v", exception, err)
	}
}

func TestPathAddressListEntryIsCheckedAtSave(t *testing.T) {
	for _, entry := range []string{"203.0.113.0/33", "a-b", "203.0.113.009"} {
		refusedOnlyWhenChanged(t, `{"path":"/a","ip_rules":{"mode":"blocklist","ips":["198.51.100.1","`+entry+`"]}}`, "not a valid IP or CIDR")
	}
	ok := `{"path_exceptions":[{"path":"/a","ip_rules":{"mode":"allowlist","ips":[" 198.51.100.1 ","2001:db8::/32"]}}]}`
	if err := ValidateRulesJSONForSave([]byte(ok)); err != nil {
		t.Fatal(err)
	}
}

func TestPathEncryptionKeyIsCheckedAtSave(t *testing.T) {
	bad := strings.Repeat("zz", 32)
	refusedOnlyWhenChanged(t, `{"path":"/a","field_rules":[{"field":"card","action":"encrypt_aes","aes_key":"`+bad+`"}]}`, "field_rules[0].aes_key must be 64 hex chars")
	refusedOnlyWhenChanged(t, `{"path":"/a","response_decrypt_aes":"`+bad+`"}`, "response_decrypt_aes must be 64 hex chars")
	refusedOnlyWhenChanged(t, `{"path":"/a","response_field_rules":[{"field":"card","action":"decrypt_aes","aes_key":"`+bad+`"}]}`, "response_field_rules[0].aes_key must be 64 hex chars")
}

func TestPathThatCanNeverMatchIsRefusedAtSave(t *testing.T) {
	for _, c := range []struct{ match, path, want string }{
		{"exact", "/admin/", "trailing"},
		{"exact", "admin", `starts with`},
		{"prefix", "admin", `starts with`},
		{"exact", "//admin", "repeated"},
		{"exact", "/a/./b", "segments are resolved"},
		{"prefix", "/a/..", "segments are resolved"},
		{"exact", "/a%20b", "decoded"},
		{"prefix", "/shop%2Fx", "decoded"},
		{"prefix", "/a;b", `";"`},
		{"regex", "^/admin/$", `ends with`},
	} {
		exception := `{"path":"` + c.path + `","match":"` + c.match + `","block":{"enabled":true}}`
		refusedOnlyWhenChanged(t, exception, c.want)
	}
	for _, c := range []struct{ match, path string }{
		{"exact", "/"}, {"prefix", "/"}, {"prefix", "/admin/"}, {"", "/a//"},
		{"prefix", "/.well-known"}, {"exact", "/a/..b"}, {"exact", "/100%"},
		{"regex", "/$"}, {"regex", "^/a/?$"}, {"regex", "^/a/$|^/b"}, {"regex", "%2F"},
	} {
		doc := `{"path_exceptions":[{"path":"` + c.path + `","match":"` + c.match + `"}]}`
		if err := ValidateRulesJSONForSave([]byte(doc)); err != nil {
			t.Errorf("%s %s: %v", c.match, c.path, err)
		}
	}
}

// A path exception without "match" is a prefix: it is checked as one, and a stored one still saves when a client
// writes the default out, or leaves it out again.
func TestPathExceptionWithoutMatchIsAPrefix(t *testing.T) {
	bare := `{"path_exceptions":[{"path":"admin","block":{"enabled":true}}]}`
	written := `{"path_exceptions":[{"path":"admin","match":"prefix","block":{"enabled":true}}]}`
	if err := ValidateRulesJSONForSave([]byte(bare)); err == nil || !strings.Contains(err.Error(), "starts with") {
		t.Errorf("a new path without a match type: %v", err)
	}
	for _, c := range [][2]string{{bare, written}, {written, bare}} {
		stored := NewStoredConfig(func() []byte { return []byte(c[0]) })
		if err := ValidateRulesJSONReplacing([]byte(c[1]), stored); err != nil {
			t.Errorf("stored %s, written %s: %v", c[0], c[1], err)
		}
	}
}
