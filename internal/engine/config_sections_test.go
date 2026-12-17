package engine

import (
	"reflect"
	"strings"
	"testing"
)

func mustParse(t *testing.T, doc string) *LoadResult {
	t.Helper()
	r, err := parseRuleMapJSON([]byte(doc))
	if err != nil {
		t.Fatalf("parse %s: %v", doc, err)
	}
	return r
}

func TestParseRuleMapJSONEmptyDocumentKeepsDefaults(t *testing.T) {
	r := mustParse(t, `{}`)
	if r.BlockThreshold != DefaultBlockThreshold || r.LogThreshold != DefaultLogThreshold {
		t.Errorf("thresholds %d/%d", r.BlockThreshold, r.LogThreshold)
	}
	if r.SIEM != nil || r.BlockPolicy != nil || r.FastScan != nil || r.SSRFBlocklist != nil || r.Geo != nil ||
		r.L7Flood != nil || r.BotProtection != nil || r.SemanticPolicies != nil || r.PathExceptions != nil ||
		r.Challenge != nil || r.ContentScan != nil {
		t.Errorf("an absent section produced a value: %+v", r)
	}
	if len(r.RuleMap) == 0 || len(r.ignored) != 0 {
		t.Errorf("rule map %d entries, ignored %v", len(r.RuleMap), r.ignored)
	}
	if _, err := parseRuleMapJSON([]byte(`[`)); err == nil {
		t.Error("a document that is not JSON must fail")
	}
}

func TestParseRuleMapJSONLimitsAndThresholds(t *testing.T) {
	r := mustParse(t, `{"thresholds":{"block":300,"log":120},"request_body_limit":"2M","request_body_in_memory_limit":4096,"response_body_limit":"1K"}`)
	if r.BlockThreshold != 300 || r.LogThreshold != 120 {
		t.Errorf("thresholds %d/%d", r.BlockThreshold, r.LogThreshold)
	}
	if r.RequestBodyLimit != 2<<20 || r.RequestBodyInMemoryLimit != 4096 || r.ResponseBodyLimit != 1024 {
		t.Errorf("limits %d %d %d", r.RequestBodyLimit, r.RequestBodyInMemoryLimit, r.ResponseBodyLimit)
	}
	// An omitted log threshold is capped at an explicit block threshold.
	if r := mustParse(t, `{"thresholds":{"block":50}}`); r.BlockThreshold != 50 || r.LogThreshold != 50 {
		t.Errorf("block-only thresholds %d/%d", r.BlockThreshold, r.LogThreshold)
	}
}

func TestParseRuleMapJSONSmallSections(t *testing.T) {
	r := mustParse(t, `{"siem":{"enabled":true,"webhook_url":"https://siem.example/in"},"geo":{"block_countries":["RU"],"allow_ips":["10.0.0.0/8"]},
		"fast_scan":{"ssrf_blocklist":["a.example"]}}`)
	if r.SIEM == nil || !r.SIEM.Enabled || r.SIEM.WebhookURL != "https://siem.example/in" {
		t.Errorf("siem %+v", r.SIEM)
	}
	if r.Geo == nil || !reflect.DeepEqual(r.Geo.BlockCountries, []string{"RU"}) || !reflect.DeepEqual(r.Geo.AllowIPs, []string{"10.0.0.0/8"}) {
		t.Errorf("geo %+v", r.Geo)
	}
	if r.SSRFBlocklist == nil || r.FastScan != r.SSRFBlocklist || !reflect.DeepEqual(r.SSRFBlocklist.SSRFBlocklist, []string{"a.example"}) {
		t.Errorf("fast_scan alias: ssrf %+v fast %+v", r.SSRFBlocklist, r.FastScan)
	}
	// "ssrf" wins over the older "fast_scan" key.
	r = mustParse(t, `{"ssrf":{"ssrf_blocklist":["new.example"]},"fast_scan":{"ssrf_blocklist":["old.example"]}}`)
	if r.SSRFBlocklist == nil || !reflect.DeepEqual(r.SSRFBlocklist.SSRFBlocklist, []string{"new.example"}) {
		t.Errorf("ssrf %+v", r.SSRFBlocklist)
	}
	// A section that does not decode is left out, not an error.
	r = mustParse(t, `{"siem":"x","geo":[1],"ssrf":3,"block_policy":true,"l7_flood":1,"bot_protection":[],"challenge":"x"}`)
	if r.SIEM != nil || r.Geo != nil || r.SSRFBlocklist != nil || r.BlockPolicy != nil || r.L7Flood != nil || r.BotProtection != nil || r.Challenge != nil {
		t.Errorf("a malformed section produced a value: %+v", r)
	}
}

func TestParseRuleMapJSONBlockPolicyDefaults(t *testing.T) {
	r := mustParse(t, `{"block_policy":{"enabled":true}}`)
	b := r.BlockPolicy
	if b == nil || !reflect.DeepEqual(b.KeyFields, []string{"remote_addr"}) || b.BlockAfterNBlocks != 5 || b.BlockDurationSec != 3600 || b.Target != BlockTargetWAF {
		t.Errorf("defaults %+v", b)
	}
	b = mustParse(t, `{"block_policy":{"key_field":"  user_agent ","block_after_n_blocks":2,"block_duration_sec":60,"target":"kernel"}}`).BlockPolicy
	if !reflect.DeepEqual(b.KeyFields, []string{"user_agent"}) || b.BlockAfterNBlocks != 2 || b.BlockDurationSec != 60 || b.Target != BlockTargetKernel {
		t.Errorf("explicit %+v", b)
	}
	b = mustParse(t, `{"block_policy":{"key_field":"ignored","key_fields":["a","b"]}}`).BlockPolicy
	if !reflect.DeepEqual(b.KeyFields, []string{"a", "b"}) {
		t.Errorf("key_fields must win over key_field: %+v", b)
	}
}

func TestParseRuleMapJSONL7FloodDropsBadAllowIPs(t *testing.T) {
	r := mustParse(t, `{"l7_flood":{"enabled":true,"key_field":" ip ","allow_ips":["1.2.3.4","nonsense","10.0.0.0/8"]}}`)
	f := r.L7Flood
	if f == nil || !reflect.DeepEqual(f.KeyFields, []string{"ip"}) || !reflect.DeepEqual(f.AllowIPs, []string{"1.2.3.4", "10.0.0.0/8"}) {
		t.Fatalf("l7_flood %+v", f)
	}
	want := []ignoredValue{{
		key: "l7_flood.allow_ips[1]", value: `"nonsense"`,
		want: "an IP or CIDR (e.g. 1.2.3.4, 10.0.0.0/8)", fallback: "the entry exempts no client",
	}}
	if !reflect.DeepEqual(r.ignored, want) {
		t.Errorf("ignored %+v, want %+v", r.ignored, want)
	}
	if got := mustParse(t, `{"l7_flood":{}}`).L7Flood; got == nil || !reflect.DeepEqual(got.KeyFields, []string{"remote_addr"}) || got.AllowIPs != nil {
		t.Errorf("empty l7_flood %+v", got)
	}
}

func TestParseRuleMapJSONBotProtectionMergesDefaults(t *testing.T) {
	r := mustParse(t, `{"bot_protection":{"enabled":true,"ua_blocklist":["EvilBot","","EvilBot"],
		"ja4_blocklist":["  AbC "," ",""],"ja3_blocklist":["DEADBEEF"]}}`)
	b := r.BotProtection
	if b == nil || b.Mode != "log" || b.BaseScore != 100 {
		t.Fatalf("bot_protection %+v", b)
	}
	wantUA := append(append([]string{}, DefaultBadBotUABlocklist()...), "EvilBot")
	if !reflect.DeepEqual(b.UABlocklist, wantUA) {
		t.Errorf("ua blocklist ends %v", b.UABlocklist[max(0, len(b.UABlocklist)-2):])
	}
	wantJA4 := append(append([]string{}, DefaultJA4Blocklist()...), "abc")
	if !reflect.DeepEqual(b.JA4Blocklist, wantJA4) {
		t.Errorf("ja4 blocklist ends %v", b.JA4Blocklist[max(0, len(b.JA4Blocklist)-2):])
	}
	wantJA3 := append(append([]string{}, DefaultJA3Blocklist()...), "deadbeef")
	if !reflect.DeepEqual(b.JA3Blocklist, wantJA3) {
		t.Errorf("ja3 blocklist ends %v", b.JA3Blocklist[max(0, len(b.JA3Blocklist)-2):])
	}
	if b.uaBlockRegex == nil && len(b.UABlocklist) > 0 {
		t.Error("the bot protection config was not prepared")
	}
	// A default entry the user repeats is not added twice.
	if defaults := DefaultJA4Blocklist(); len(defaults) > 0 {
		got := mustParse(t, `{"bot_protection":{"ja4_blocklist":["`+strings.ToUpper(defaults[0])+`"]}}`).BotProtection
		if len(got.JA4Blocklist) != len(defaults) {
			t.Errorf("a repeated default grew the list from %d to %d", len(defaults), len(got.JA4Blocklist))
		}
	}
	if b := mustParse(t, `{"bot_protection":{"mode":"block","base_score":40}}`).BotProtection; b.Mode != "block" || b.BaseScore != 40 {
		t.Errorf("explicit mode and score replaced: %+v", b)
	}
}

func TestParseRuleMapJSONChallengeDefaults(t *testing.T) {
	c := mustParse(t, `{"challenge":{"type":"bogus"}}`).Challenge
	if c == nil || c.Type != ChallengeTypeJS || c.CookieTTLSec != 3600 || c.Trigger != "always" {
		t.Fatalf("challenge %+v", c)
	}
	if c.CustomBlockHTML != DefaultCustomBlockHTML || c.CustomWAFBlockJSON != DefaultWAFBlockJSON || c.CustomGeoBlockXML != DefaultGeoBlockXML ||
		c.CustomIPRepBlockHTML != DefaultCustomIPRepBlockHTML || c.CustomPolicyBlockXML != DefaultPolicyBlockXML ||
		!reflect.DeepEqual(c.GoodBotAllowlist, DefaultGoodBotAllowlist) {
		t.Errorf("template defaults missing: %+v", c)
	}
	c = mustParse(t, `{"challenge":{"type":"turnstile","cookie_ttl_sec":60,"trigger":"suspicious","custom_block_html":"<b>no</b>"}}`).Challenge
	if c.Type != ChallengeTypeTurnstile || c.CookieTTLSec != 60 || c.Trigger != "suspicious" || c.CustomBlockHTML != "<b>no</b>" {
		t.Errorf("explicit values replaced: %+v", c)
	}
}

func TestParseRuleMapJSONSectionErrorsAndOrder(t *testing.T) {
	for _, tc := range []struct{ name, doc, want string }{
		{"semantic_policies not an object", `{"semantic_policies":3}`, "semantic_policies:"},
		{"content_scan not an object", `{"content_scan":3}`, "content_scan:"},
		{"path_exceptions not a list", `{"path_exceptions":3}`, "path_exceptions:"},
		{"categories not an object", `{"categories":3}`, ""},
		{"category entry not an object", `{"categories":{"SQLi":3}}`, "categories.SQLi:"},
	} {
		_, err := parseRuleMapJSON([]byte(tc.doc))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want it to contain %q", tc.name, err, tc.want)
		}
	}
	// The first failing section in document order of the parser reports, whatever the key order.
	_, err := parseRuleMapJSON([]byte(`{"path_exceptions":3,"semantic_policies":3}`))
	if err == nil || !strings.HasPrefix(err.Error(), "semantic_policies:") {
		t.Errorf("error %v, want the semantic_policies one first", err)
	}
}

func TestParseRuleMapJSONSemanticPoliciesIgnoredValues(t *testing.T) {
	r := mustParse(t, `{"semantic_policies":{"on_uninspected":"maybe","sql":{"base_score":99999}}}`)
	if r.SemanticPolicies == nil || r.SemanticPolicies.OnUninspected != "" {
		t.Fatalf("semantic_policies %+v", r.SemanticPolicies)
	}
	keys := map[string]bool{}
	for _, ig := range r.ignored {
		keys[ig.key] = true
	}
	if !keys["semantic_policies.on_uninspected"] || !keys["semantic_policies.sql.base_score"] || len(r.ignored) != 2 {
		t.Errorf("ignored %+v", r.ignored)
	}
}

func TestParseRuleMapJSONPathExceptions(t *testing.T) {
	r := mustParse(t, `{"path_exceptions":[
		{"path":"/a"},
		{"path":"/api/v1","match":"prefix"},
		{"path":"^/re[0-9]+$","match":"regex"},
		{"path":"/exact","match":"exact"},
		{"path":"/api/v1/users","match":"exact"}
	]}`)
	var got []string
	for _, e := range r.PathExceptions {
		got = append(got, e.Match+":"+e.Path)
	}
	// Exact beats the rest, then the longer path wins; a stable sort keeps the saved order of equals.
	want := []string{"exact:/api/v1/users", "exact:/exact", "regex:^/re[0-9]+$", "prefix:/api/v1", "prefix:/a"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
	for _, e := range r.PathExceptions {
		if e.Match == "regex" && e.compiledRegex == nil {
			t.Error("a regex exception was not compiled")
		}
	}
	// A regex that does not compile stays uncompiled instead of failing the document.
	r = mustParse(t, `{"path_exceptions":[{"path":"(","match":"regex"}]}`)
	if len(r.PathExceptions) != 1 || r.PathExceptions[0].compiledRegex != nil {
		t.Errorf("bad regex %+v", r.PathExceptions)
	}
}

func TestParseRuleMapJSONPathOverridesReportIgnoredValues(t *testing.T) {
	r := mustParse(t, `{"path_exceptions":[{"path":"/a","semantic_override":{"sql":{"base_score":99999}},"rule_override":{"log_threshold":0}}]}`)
	var keys []string
	for _, ig := range r.ignored {
		keys = append(keys, ig.key)
	}
	if len(keys) == 0 || !strings.HasPrefix(keys[0], "path_exceptions[0].semantic_override.") {
		t.Errorf("ignored keys %v", keys)
	}
}

func TestParseRuleMapJSONCategories(t *testing.T) {
	strict := mustParse(t, `{"categories":{"XSS":{"base_score":77},"SQLi":{"disabled":true}}}`)
	if strict.RuleMap == nil {
		t.Fatal("no rule map")
	}
	var sawXSS, sawSQLi bool
	for _, m := range strict.RuleMap {
		if m.Category == "XSS" {
			sawXSS = true
			if m.BaseScore != 77 {
				t.Errorf("XSS score %d", m.BaseScore)
			}
		}
		if m.Category == "SQLi" {
			sawSQLi = true
		}
	}
	if !sawXSS || sawSQLi {
		t.Errorf("XSS present %v, a disabled SQLi present %v", sawXSS, sawSQLi)
	}
	// Legacy format: category objects at the root; an entry that does not decode is skipped.
	legacy := mustParse(t, `{"XSS":{"base_score":55},"LFI":"broken","Unknown":{"base_score":1}}`)
	for _, m := range legacy.RuleMap {
		if m.Category == "XSS" && m.BaseScore != 55 {
			t.Errorf("legacy XSS score %d", m.BaseScore)
		}
	}
}
