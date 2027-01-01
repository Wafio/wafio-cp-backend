// Package engine: the semantic engines and the rules_json configuration that drives them.
package engine

import (
	"encoding/json"
	"fmt"
)

// CategoryMeta is score and sensitivity per attack category (from config file).
type CategoryMeta struct {
	BaseScore   int     `json:"base_score"`
	Sensitivity int     `json:"sensitivity"`
	Confidence  float64 `json:"confidence"`
	Disabled    bool    `json:"disabled,omitempty"`
}

// CategoryConfig is the file format: category name -> meta.
type CategoryConfig map[string]CategoryMeta

// Default threshold when not present in file.
const (
	DefaultBlockThreshold = 150
	DefaultLogThreshold   = 80
)

// defaultRulesJSON is default config for new projects. Must match current config shape: geo, siem, l7_flood, block_policy, ssrf, semantic_policies, body limits.
// It holds no score thresholds, base scores or categories: a detection either blocks or logs.
// The WAF agent carries a byte-identical copy (BUILTIN_RULES_JSON); change both together.
//
// Tuning rationale (FP minimization for rich-text apps, TinyMCE, WordPress):
//   - xss block_threshold 3.8 (was 3.2) - prevents false blocks from isolated dangerous-attribute
//     signals (contenteditable, tabindex, autofocus) that rich-text editors emit. Real XSS payloads
//     (<script>, event handlers with JS sinks) produce evidence scores well above 3.8.
//   - sql block_threshold 4.0 (was 3.6) - raises the bar for SQL semantic to require stronger
//     evidence, avoiding FP on natural-language SQL mentions in blog/doc content.
//   - cmd/lfi/php/python/java block_threshold 3.2 (was 3.0) - slight raise reduces FP from
//     shell-like text or path segments in legitimate content while keeping clear payloads detectable.
//   - ssrf block_threshold kept at 2.5 - SSRF is already header-excluded; query-param SSRF
//     must remain strict because metadata-URL attacks are high severity.
const defaultRulesJSON = `{"geo":{"allow_ips":[],"block_ips":[],"allow_countries":[],"block_countries":[],"block_unknown_country":true},"siem":{"enabled":false,"webhook_url":""},"ssrf":{},"bot_protection":{"enabled":false,"mode":"off","base_score":100},"l7_flood":{"enabled":true,"key_fields":["remote_addr","user_agent"],"window_sec":60,"max_requests":500,"allow_ips":[]},"challenge":{"enabled":false,"type":"js_challenge","site_key":"","secret_key":"","cookie_ttl_sec":3600,"trigger":"always","simulation":false,"ip_rep_enabled":false,"ip_rep_block_level1":true,"ip_rep_block_level2":false,"good_bot_allowlist":["Googlebot","Googlebot-Image","Googlebot-Video","Google-InspectionTool","bingbot","BingPreview","DuckDuckBot","YandexBot","Baiduspider","Slurp","facebookexternalhit","Twitterbot","LinkedInBot","Applebot","AhrefsBot","SemrushBot","MJ12bot"],"template_version":3},"semantic_policies":{"sql":{"block_threshold":4.0,"soft_threshold":2.5},"xss":{"block_threshold":3.8,"soft_threshold":2.2},"cmd":{"block_threshold":3.2,"soft_threshold":1.6},"lfi":{"block_threshold":3.2,"soft_threshold":1.5},"ssrf":{"block_threshold":2.5,"soft_threshold":1.5},"php":{"block_threshold":3.2,"soft_threshold":1.6},"python":{"block_threshold":3.2,"soft_threshold":1.6},"java":{"block_threshold":3.2,"soft_threshold":1.6},"nosql":{"block_threshold":3.0,"soft_threshold":1.5},"ssti":{"block_threshold":3.0,"soft_threshold":1.8},"xxe":{"block_threshold":2.5,"soft_threshold":1.5},"deser":{"block_threshold":2.5,"soft_threshold":1.5}},"block_policy":{"enabled":true,"key_fields":["remote_addr","user_agent"],"block_duration_sec":3600,"block_after_n_blocks":100,"target":"waf"},"request_body_limit":"5M"}`

// DefaultRulesJSON is the rules_json of a project that has none stored. The WAF agent has the same
// document; a new project is created with NewProjectRulesJSON.
func DefaultRulesJSON() []byte {
	return []byte(defaultRulesJSON)
}

// NewProjectRulesJSON is the rules_json a new project is created with: DefaultRulesJSON with the challenge
// on for detected bots only, its page answered 403 and only recorded in Monitor mode, link previews as the only names let through, the
// search engines of the ready list as good bots, the three checks of bot protection on for when it is
// switched on, a flood limit per address, an IPv6 client counted by its /64, and a compressed body past
// the unpacking limits refused.
func NewProjectRulesJSON() []byte {
	var doc map[string]any
	if err := json.Unmarshal([]byte(defaultRulesJSON), &doc); err != nil {
		panic("engine: default rules are not valid JSON")
	}
	section := func(name string) map[string]any { return doc[name].(map[string]any) }

	challenge := section("challenge")
	challenge["enabled"] = true
	challenge["trigger"] = "on_bot_detect"
	challenge["page_status"] = 403
	challenge["follow_mode"] = true
	challenge["good_bot_allowlist"] = []string{"facebookexternalhit", "Twitterbot", "LinkedInBot"}
	challenge["template_version"] = CurrentChallengeTemplateVersion

	var goodBots []GoodBot
	for _, id := range searchEngines {
		goodBots = append(goodBots, searchEngineGoodBot(id))
	}
	section("bot_protection")["good_bots"] = goodBots
	for _, check := range []string{"header_checks", "client_hints_check", "browser_impersonation_check"} {
		section("bot_protection")[check] = true
	}
	section("l7_flood")["max_requests_per_address"] = 10000
	section("l7_flood")["ipv6_network"] = true
	section("block_policy")["ipv6_network"] = true
	section("block_policy")["count_window_sec"] = 86400
	section("semantic_policies")["on_decompress_limit"] = OnUninspectedBlock

	out, err := json.Marshal(doc)
	if err != nil {
		panic("engine: new project rules: " + err.Error())
	}
	return out
}

// prefixToCategory maps the key of a RuleMap entry to its category. 921 ProtocolAttack is the score of
// the header injection detector. The numbers are only keys.
var prefixToCategory = map[int]string{
	921: "ProtocolAttack",
	930: "LFI",
	932: "RCE",
	933: "PHP",
	935: "SSRF",
	936: "Python",
	941: "XSS",
	942: "SQLi",
	944: "Java",
}

// SIEMConfig is the "siem" block in rules.json (optional). Webhook only.
type SIEMConfig struct {
	Enabled    bool   `json:"enabled"`
	WebhookURL string `json:"webhook_url"` // POST event JSON to URL (SIEM API, collector)
}

// block_policy.target: "kernel" also drops the client at the host firewall for the block duration.
const (
	BlockTargetWAF    = "waf"
	BlockTargetKernel = "kernel"
)

// BlockPolicyConfig is the "block_policy" block in rules.json (optional). E.g. block client 1h after 5 blocks.
// KeyFields: composite key (AND). Blocks are counted per combination of values; e.g. ["remote_addr", "user_agent"].
// Supported fields: remote_addr, user_agent, host, request_id, header:Header-Name (case-sensitive).
type BlockPolicyConfig struct {
	Enabled           bool     `json:"enabled"`
	BlockAfterNBlocks int      `json:"block_after_n_blocks"` // e.g. 5
	BlockDurationSec  int      `json:"block_duration_sec"`   // e.g. 3600 (1 hour)
	KeyField          string   `json:"key_field"`            // deprecated: use key_fields
	KeyFields         []string `json:"key_fields"`           // e.g. ["remote_addr", "user_agent"]
	Target            string   `json:"target"`               // "waf" (default, also "") or "kernel"
	// IPv6Network counts an IPv6 client by its /64. Absent, as in older documents: by the full address.
	IPv6Network bool `json:"ipv6_network,omitempty"`
	// CountWindowSec starts the count of blocks again this long after it began. 0 or absent, as in
	// older documents: the count never starts again.
	CountWindowSec int `json:"count_window_sec,omitempty"`
}

// SSRFBlocklistConfig is the "ssrf" / "fast_scan" block in rules.json (optional). SSRF blocklist only.
// "fast_scan" key is accepted for backward compatibility.
type SSRFBlocklistConfig struct {
	SSRFBlocklistPath string   `json:"ssrf_blocklist_path"` // optional: path to file on server (one host/suffix per line)
	SSRFBlocklist     []string `json:"ssrf_blocklist"`      // optional: lines from dashboard (host or .suffix per line); preferred over path
}

// SemanticPoliciesConfig is the "semantic_policies" block in rules.json (optional).
// Allows per-project tuning of semantic engine evidence thresholds.
// Omitted fields use engine defaults. Each sub-key is optional.
type SemanticPoliciesConfig struct {
	SQL            *SemanticPolicyJSON `json:"sql"`
	XSS            *SemanticPolicyJSON `json:"xss"`
	CMD            *SemanticPolicyJSON `json:"cmd"`
	PHP            *SemanticPolicyJSON `json:"php"`
	Python         *SemanticPolicyJSON `json:"python"`
	LFI            *SemanticPolicyJSON `json:"lfi"`
	SSRF           *SemanticPolicyJSON `json:"ssrf"`
	Java           *SemanticPolicyJSON `json:"java"`
	NoSQL          *SemanticPolicyJSON `json:"nosql"`
	SSTI           *SemanticPolicyJSON `json:"ssti"`
	XXE            *SemanticPolicyJSON `json:"xxe"`
	Deser          *SemanticPolicyJSON `json:"deser"`
	LDAP           *SemanticPolicyJSON `json:"ldap"`
	ProtoPollution *SemanticPolicyJSON `json:"proto_pollution"`
	// JWT (alg:none / unsigned / jku-x5u / kid traversal, block-tier) and
	// GraphQL introspection (LOG-tier) read disabled and base_score only
	// (0–9999, 0 = off, absent = the agent's default).
	JWT     *SemanticPolicyJSON `json:"jwt"`
	GraphQL *SemanticPolicyJSON `json:"graphql"`
	// The four LOG-tier visibility detectors read disabled only: they have no
	// thresholds and no base score of their own, so a base_score or a threshold
	// under these keys is accepted and ignored. Absent = on.
	HeaderInjection *SemanticPolicyJSON `json:"header_injection"`
	OpenRedirect    *SemanticPolicyJSON `json:"open_redirect"`
	PromptInjection *SemanticPolicyJSON `json:"prompt_injection"`
	Anomaly         *SemanticPolicyJSON `json:"anomaly"`
	// InspectionOff: no engine inspects the project's requests; they are
	// allowed after the infrastructure checks.
	InspectionOff bool `json:"inspection_off"`
	// DisableSemantic is the key of a document written before inspection_off, with the same meaning. It
	// is read and never written (InspectionIsOff answers for both). disable_rule_based, the other half
	// of the old pair, is not read.
	DisableSemantic bool `json:"disable_semantic"`
	// ScanAllHeaders: nil or true = the semantic engines scan every header outside
	// the structural denylist. false = only User-Agent, Referer, Cookie,
	// Origin and redacted Authorization are scanned, and a request carrying any
	// other non-structural header is reported as partly uninspected (coverage
	// headers_unscanned). A per-project escape hatch for header-borne false
	// positives.
	ScanAllHeaders *bool `json:"scan_all_headers,omitempty"`
	// RecordWeakDetections: nil or true = a weak detection (one that logs, with a category) is
	// recorded as a LOG decision. false = it is let through without a decision row. A save refuses
	// any other value. Only the Rust WAF agent applies it.
	RecordWeakDetections *bool `json:"record_weak_detections,omitempty"`
	// OnUninspected: what a request gets when part of it was inspected by no
	// engine: any semantic coverage gap or unfinished script rule, or a body
	// the transport could not decode (application/uninspected.go). "" or
	// "log" = an allow becomes LOG; "block" = an allow or LOG becomes BLOCK,
	// except when every gap is load-induced (decode budget, script busy or
	// wall-clock stop) or an operator choice (engine switched off or
	// weakened): that stays LOG.
	OnUninspected string `json:"on_uninspected,omitempty"`
	// OnDecompressLimit: "block" refuses a compressed body past a limit of unpacking (expansion ratio,
	// size, number of codings). "" or "log", as in older documents, forwards it with its coverage note.
	OnDecompressLimit string `json:"on_decompress_limit,omitempty"`
}

// InspectionIsOff reports whether the document switches inspection off, by inspection_off or by the
// older disable_semantic. A nil receiver is a project with no semantic_policies block: inspection is on.
func (s *SemanticPoliciesConfig) InspectionIsOff() bool {
	return s != nil && (s.InspectionOff || s.DisableSemantic)
}

// on_uninspected values (semantic_policies.on_uninspected).
const (
	OnUninspectedLog   = "log"
	OnUninspectedBlock = "block"
)

// SemanticPolicyJSON is the JSON representation of a single engine's semantic policy.
// Only non-zero values override the defaults.
type SemanticPolicyJSON struct {
	BlockThreshold float64 `json:"block_threshold"`
	SoftThreshold  float64 `json:"soft_threshold"`

	// BaseScore is used by the score-based engines (LDAP, prototype pollution)
	// instead of BlockThreshold. Those engines emit a fixed score rather than
	// comparing evidence against a 0-10 threshold, so their numbers live on the
	// decision-engine scale (block at 150) and not on the threshold scale.
	//
	// They used to overload BlockThreshold for this, which is why the shipped
	// defaults carried values of 180 and 185 in a field documented as 0-10.
	// BlockThreshold is still read as a fallback so configs written before this
	// field existed keep working.
	//
	// NoSQL, SSTI, XXE and deserialization also read base_score: the
	// decision-scale score of their block-tier verdicts, independent of the
	// SQLi/Java categories they used to borrow it from. Their block_threshold
	// stays on the evidence scale, so there is no legacy fallback for them:
	// absent = the engine's default, 0 = engine disabled.
	//
	// SQL, XSS, CMD, PHP, Python, LFI, SSRF and Java read it too: set,
	// it replaces the base score of the category the engine otherwise falls
	// back to (SQLi, XSS, RCE, PHP, Python, LFI, SSRF, Java), so the engine
	// does not depend on the categories block. Absent = category value,
	// then the DefaultRulesJSON default; 0 = engine disabled.
	BaseScore *int `json:"base_score,omitempty"`

	// method_threshold, route_threshold and method_risk were removed on
	// 2026-09-27: no request path ever supplied a method or route to the
	// engines, so they never applied. Old rules_json that still carries them
	// decodes fine (unknown keys are ignored).

	Disabled bool `json:"disabled"` // if true, skip this engine entirely

	// Action is what the engine does with a detection that would block: "block"
	// (absent = block) or "log", which turns it into a LOG decision that keeps the
	// category, score and detail of the block. A path override that sets no action
	// inherits the project's. Disabled wins over it. The Rust WAF agent applies it;
	// an engine that only logs accepts "log" and is unchanged.
	Action EngineAction `json:"action,omitempty"`

	// blockThresholdSet records that the JSON carried a block_threshold key,
	// so resolveBaseScore can tell a legacy explicit 0 (engine off) from an
	// omitted key (engine default).
	blockThresholdSet bool
}

// EngineAction is the value of an engine policy's "action" key.
type EngineAction string

const (
	EngineActionBlock EngineAction = "block"
	EngineActionLog   EngineAction = "log"
)

// UnmarshalJSON keeps a value that is not a string as its JSON text, so that the checks after the
// decode name the key and the value instead of failing here with a message that has no key path.
func (a *EngineAction) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) != nil {
		s = string(data)
	}
	*a = EngineAction(s)
	return nil
}

// UnmarshalJSON decodes the policy and records whether block_threshold was
// present (see blockThresholdSet).
func (j *SemanticPolicyJSON) UnmarshalJSON(data []byte) error {
	type plain SemanticPolicyJSON
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err == nil {
		if raw, ok := keys["block_threshold"]; ok && string(raw) != "null" {
			v.blockThresholdSet = true
		}
	}
	*j = SemanticPolicyJSON(v)
	return nil
}

// thresholdPolicies returns every engine whose block_threshold/soft_threshold
// live on the 0-100 evidence scale. LDAP and prototype pollution are excluded
// deliberately; they are score-scale and validated separately.
func (s *SemanticPoliciesConfig) thresholdPolicies() map[string]*SemanticPolicyJSON {
	if s == nil {
		return nil
	}
	return map[string]*SemanticPolicyJSON{
		"sql":    s.SQL,
		"xss":    s.XSS,
		"cmd":    s.CMD,
		"php":    s.PHP,
		"python": s.Python,
		"lfi":    s.LFI,
		"ssrf":   s.SSRF,
		"java":   s.Java,
		"nosql":  s.NoSQL,
		"ssti":   s.SSTI,
		"xxe":    s.XXE,
		"deser":  s.Deser,
	}
}

// resolveBaseScore returns the score-scale value for the engines that emit a
// fixed score. Prefers base_score; falls back to the legacy block_threshold
// overload so pre-existing project configs keep working (an explicit 0 there
// still disables). A policy with neither (`{}` or only `disabled: false`)
// gets def, the engine default; it used to resolve to 0 and silently switch
// the engine off.
func (j *SemanticPolicyJSON) resolveBaseScore(def int) int {
	if j.BaseScore != nil {
		return *j.BaseScore
	}
	if j.blockThresholdSet || j.BlockThreshold != 0 {
		return int(j.BlockThreshold)
	}
	return def
}

// L7FloodConfig is the "l7_flood" block in rules.json (optional). L7 HTTP flood protection: block client when request count in window exceeds limit.
type L7FloodConfig struct {
	Enabled     bool     `json:"enabled"`
	MaxRequests int      `json:"max_requests"` // max requests per window (e.g. 100)
	WindowSec   int      `json:"window_sec"`   // window in seconds (e.g. 60 = 1 minute)
	KeyField    string   `json:"key_field"`    // deprecated: use key_fields
	KeyFields   []string `json:"key_fields"`   // e.g. ["remote_addr"]; same semantics as block_policy
	// AllowIPs exempts trusted clients (IPs/CIDRs, matched against the client
	// IP from RemoteAddr) from the flood limit only; every other check applies.
	AllowIPs []string `json:"allow_ips"`
	// MaxRequestsPerAddress is a second limit in the same window that counts by client address alone, so
	// a changing User-Agent or header does not evade it. 0 = none.
	MaxRequestsPerAddress int `json:"max_requests_per_address,omitempty"`
	// IPv6Network counts an IPv6 client by its /64. Absent, as in older documents: by the full address.
	IPv6Network bool `json:"ipv6_network,omitempty"`
}

// GeoConfig is the "geo" block in rules.json (optional). Per-client geoblocking: country and/or IP.
// - BlockCountries: block these ISO 3166-1 alpha-2 codes (e.g. ["RU", "CN"]).
// - AllowCountries: if non-empty, only these countries allowed; all others blocked (whitelist).
// - BlockIPs: block these IPs or CIDRs (e.g. ["1.2.3.4", "10.0.0.0/8"]).
// - AllowIPs: allow these IPs/CIDRs even if country would be blocked (bypass list).
// Country lookup requires a GeoIP DB (e.g. MaxMind GeoLite2); if unavailable, country rules are skipped.
type GeoConfig struct {
	BlockCountries []string `json:"block_countries"` // ISO 3166-1 alpha-2
	AllowCountries []string `json:"allow_countries"` // whitelist: only these allowed
	BlockIPs       []string `json:"block_ips"`       // IP or CIDR
	AllowIPs       []string `json:"allow_ips"`       // bypass: allow even if country blocked
	// With AllowCountries: also refuse a public address the database has no country for. Absent is false.
	BlockUnknownCountry bool `json:"block_unknown_country,omitempty"`
}

// PathSemanticOverride allows per-path semantic engine configuration overrides.
// Only non-nil fields override the global config. Used in PathExceptionConfig.SemanticOverride.
type PathSemanticOverride struct {
	SQL            *SemanticPolicyJSON `json:"sql,omitempty"`
	XSS            *SemanticPolicyJSON `json:"xss,omitempty"`
	CMD            *SemanticPolicyJSON `json:"cmd,omitempty"`
	PHP            *SemanticPolicyJSON `json:"php,omitempty"`
	Python         *SemanticPolicyJSON `json:"python,omitempty"`
	LFI            *SemanticPolicyJSON `json:"lfi,omitempty"`
	SSRF           *SemanticPolicyJSON `json:"ssrf,omitempty"`
	Java           *SemanticPolicyJSON `json:"java,omitempty"`
	NoSQL          *SemanticPolicyJSON `json:"nosql,omitempty"`
	SSTI           *SemanticPolicyJSON `json:"ssti,omitempty"`
	XXE            *SemanticPolicyJSON `json:"xxe,omitempty"`
	Deser          *SemanticPolicyJSON `json:"deser,omitempty"`
	LDAP           *SemanticPolicyJSON `json:"ldap,omitempty"`
	ProtoPollution *SemanticPolicyJSON `json:"proto_pollution,omitempty"`
	// JWT and GraphQL read disabled and base_score only, as in
	// semantic_policies. Switching them off on a path adds no
	// engine_disabled coverage flag: no other engine covers either, so there
	// is no gap to report.
	JWT     *SemanticPolicyJSON `json:"jwt,omitempty"`
	GraphQL *SemanticPolicyJSON `json:"graphql,omitempty"`
	// The four visibility detectors read disabled only (absent = inherit,
	// false = on, true = off); a base_score or threshold under them is ignored.
	HeaderInjection *SemanticPolicyJSON `json:"header_injection,omitempty"`
	OpenRedirect    *SemanticPolicyJSON `json:"open_redirect,omitempty"`
	PromptInjection *SemanticPolicyJSON `json:"prompt_injection,omitempty"`
	Anomaly         *SemanticPolicyJSON `json:"anomaly,omitempty"`
}

// UnmarshalJSON rejects unsupported path engines instead of silently ignoring protection changes.
func (ov *PathSemanticOverride) UnmarshalJSON(data []byte) error {
	type plain PathSemanticOverride
	var value plain
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for key := range fields {
		switch key {
		case "sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java", "nosql", "ssti", "xxe", "deser", "ldap", "proto_pollution", "jwt", "graphql",
			"header_injection", "open_redirect", "prompt_injection", "anomaly":
		default:
			return fmt.Errorf("semantic_override.%s is unsupported", key)
		}
	}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*ov = PathSemanticOverride(value)
	return nil
}

// PathRuleOverride allows per-path score overrides: the log and block
// thresholds and the category scores. Only non-nil fields override the global
// config. Used in PathExceptionConfig.RuleOverride.
//
// A threshold outside 1–9999 is dropped at parse (the project threshold
// applies, see sanitizeRuleOverride); a category override keeps the project's
// effective value for every field it omits.
type PathRuleOverride struct {
	BlockThreshold *int                    `json:"block_threshold,omitempty"` // override global block score threshold
	LogThreshold   *int                    `json:"log_threshold,omitempty"`   // override global log score threshold
	Categories     map[string]CategoryMeta `json:"categories,omitempty"`      // per-category overrides (keyed by category name e.g. "SQLi", "XSS")

	// rawCategories keeps each category override's JSON so parseRuleMapJSON
	// can lay it over the project's effective category.
	rawCategories map[string]json.RawMessage
}

// UnmarshalJSON decodes the override and keeps the raw category objects (see
// rawCategories).
func (o *PathRuleOverride) UnmarshalJSON(data []byte) error {
	type plain PathRuleOverride
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	var raw struct {
		Categories map[string]json.RawMessage `json:"categories"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	v.rawCategories = raw.Categories
	*o = PathRuleOverride(v)
	return nil
}

// PathIPRules defines per-path IP-based access control.
// Mode "allowlist": only listed IPs may access this path; all others are blocked.
// Mode "blocklist": listed IPs are blocked; all others are allowed.
// IPs may be single addresses ("1.2.3.4"), CIDR ranges ("10.0.0.0/24"),
// or bare prefix-lengths ("/24" matched against the client subnet).
type PathIPRules struct {
	Mode string   `json:"mode"` // "allowlist" | "blocklist"
	IPs  []string `json:"ips"`  // list of IPs / CIDRs
}

// PathFieldRule defines a field-level transformation or masking rule for a path.
// Fields are extracted from the request body/query/headers before WAF inspection.
type PathFieldRule struct {
	Field   string   `json:"field"`             // field name (e.g. "password", "token")
	Source  string   `json:"source"`            // "any" | "body.json" | "urlencoded" | "multipart" | "form" (urlencoded or multipart); "query" | "header" are not applied
	Action  string   `json:"action"`            // "mask" | "encrypt_aes" | "decrypt_aes"
	AESKey  string   `json:"aes_key,omitempty"` // hex-encoded AES-256 key (32 bytes = 64 hex chars); required for encrypt_aes/decrypt_aes
	Methods []string `json:"methods,omitempty"` // HTTP methods this rule applies to (e.g. ["POST","PUT"]); empty = all methods
	// OnFailure says what happens to a request whose field cannot be encrypted: "forward" (default, also "") sends it on
	// as it came, "refuse" refuses it in Block mode. For encrypt_aes only.
	OnFailure string `json:"on_failure,omitempty"`
}

// PathLoginProtection configures brute-force / login-attempt rate limiting for a path.
// The WAF agent counts the attempts with the same limiter as L7 flood.
// Multiple identifier types can be enabled simultaneously; each tracks independently.
type PathLoginProtection struct {
	Enabled         bool     `json:"enabled"`
	MaxAttempts     int      `json:"max_attempts"`               // max allowed attempts in window (e.g. 3)
	WindowSec       int      `json:"window_sec"`                 // counting window in seconds (e.g. 60)
	LockoutSec      int      `json:"lockout_sec"`                // lockout duration after exceeding limit (e.g. 300)
	ByIP            bool     `json:"by_ip"`                      // track by real client IP (X-Forwarded-For / X-Real-IP aware)
	ByUserAgent     bool     `json:"by_user_agent"`              // track by User-Agent header value
	IdentifierField string   `json:"identifier_field,omitempty"` // track by body field (e.g. "username"); if set and field absent → skip all checks (not a login attempt)
	Methods         []string `json:"methods,omitempty"`          // HTTP methods this protection applies to (e.g. ["POST"]); empty = all methods
}

// ResponseFieldRule defines a field-level decryption rule applied to a JSON response body.
// The WAF intercepts the response, decrypts the named field(s), and forwards the plaintext JSON to the client.
// The stored value on the upstream remains unchanged.
type ResponseFieldRule struct {
	Field  string `json:"field"`             // dot-notation path in the JSON object (e.g. "data.secret", "token")
	Action string `json:"action"`            // "decrypt_aes"
	AESKey string `json:"aes_key,omitempty"` // hex-encoded AES-256 key (64 hex chars); required for decrypt_aes
}

// PathExceptionConfig defines a per-path WAF exception rule.
// When a request URI matches the path pattern, the specified WAF engines can be disabled
// entirely or overridden with custom configuration. Exceptions are evaluated in order; first match wins.
//
// Security notes:
//   - Path is cleaned before matching (resolves . and ..) to prevent traversal bypass.
//   - Path parameters (";jsessionid=…", matrix params) are stripped from every
//     segment first, so "/admin;x/y" and "/public/..;/admin" match the way
//     servlet containers route them.
//   - Case folding follows CaseInsensitiveMatch: on by default for block /
//     ip_rules exceptions, off for engine-disable exceptions.
//   - Regex patterns use Go RE2 semantics (no catastrophic backtracking risk).
//   - Max path length 500 bytes; max 50 exceptions per app. A save also holds a regex
//     path to 2048 RE2 instructions.
//
// PathBlockConfig hard-blocks a path for every client (403 by default).
type PathBlockConfig struct {
	Status  int    `json:"status,omitempty"`  // HTTP status (default 403; 400..599)
	Message string `json:"message,omitempty"` // human-readable reason surfaced in logs
}

// PathRateLimitConfig is a fixed-window per-client rate limit scoped to the
// matching path (429 when exceeded).
type PathRateLimitConfig struct {
	MaxRequests int `json:"max_requests"` // allowed requests per window (1..1_000_000)
	WindowSec   int `json:"window_sec"`   // window seconds (1..86400)
	// IPv6Network counts an IPv6 client by its /64. Absent, as in older documents: by the full address.
	IPv6Network bool `json:"ipv6_network,omitempty"`
}

// PathTuningConfig embeds custom-rule engine tuning into a path rule: the
// effect (skip lists + weaken) applies only to requests matching this path
// exception, and is merged into the per-request TuningPlan with the same
// semantics as custom tuning rules.
// ScanMode is NOT used here: a path turns inspection off with
// inspection_off, so validation rejects scan_mode outright.
type PathTuningConfig struct {
	Target TuningTarget `json:"target,omitempty"` // restricts the effect to specific request components (empty = whole request)
	Effect TuningEffect `json:"effect"`           // skip_semantic / weaken (no scan_mode)
}

type PathExceptionConfig struct {
	Disabled           bool                  `json:"disabled,omitempty"`             // when true, this rule is skipped entirely; false (default/omitted) = active
	Path               string                `json:"path"`                           // pattern: prefix/exact string or RE2 regex
	Match              string                `json:"match"`                          // "prefix" (default) | "exact" | "regex"
	CaseInsensitive    *bool                 `json:"case_insensitive,omitempty"`     // nil = auto (see CaseInsensitiveMatch); explicit value wins
	InspectionOff      bool                  `json:"inspection_off"`                 // no engine inspects matching requests
	DisableSemantic    bool                  `json:"disable_semantic"`               // key of a document written before inspection_off: read as the same off, never written
	Comment            string                `json:"comment,omitempty"`              // optional human-readable label (not evaluated)
	SemanticOverride   *PathSemanticOverride `json:"semantic_override,omitempty"`    // per-path semantic engine config overrides (applied when semantic not fully disabled)
	RuleOverride       *PathRuleOverride     `json:"rule_override,omitempty"`        // per-path log/block threshold and category score overrides (applied unless inspection is off)
	Tuning             *PathTuningConfig     `json:"tuning,omitempty"`               // per-path engine tuning: skip semantic engines, weaken scores (no scan_mode)
	IPRules            *PathIPRules          `json:"ip_rules,omitempty"`             // per-path IP allow/block rules
	BodySizeLimit      int64                 `json:"body_size_limit,omitempty"`      // per-path body size limit in bytes (0 = inherit global)
	LoginProtection    *PathLoginProtection  `json:"login_protection,omitempty"`     // brute-force login protection
	Block              *PathBlockConfig      `json:"block,omitempty"`                // hard block this path for everyone (403 by default)
	AccessBelow        bool                  `json:"access_below,omitempty"`         // block and ip_rules also hold where a more specific exception decides
	AccessOpen         bool                  `json:"access_open,omitempty"`          // access_below of less specific exceptions does not hold here
	MatchScript        bool                  `json:"match_script,omitempty"`         // an exemption by file ending also has to match the script FastCGI runs
	RateLimit          *PathRateLimitConfig  `json:"rate_limit,omitempty"`           // fixed-window per-client rate limit (429 when exceeded)
	FieldRules         []PathFieldRule       `json:"field_rules,omitempty"`          // per-field masking/encryption rules (request)
	ResponseDecryptAES string                `json:"response_decrypt_aes,omitempty"` // hex-encoded AES-256 key; decrypt entire response body before sending to client
	ResponseFieldRules []ResponseFieldRule   `json:"response_field_rules,omitempty"` // per-field decryption rules applied to JSON response body
}

// InspectionIsOff reports whether the exception switches inspection off, by
// inspection_off or by the older disable_semantic.
func (e *PathExceptionConfig) InspectionIsOff() bool {
	return e.InspectionOff || e.DisableSemantic
}

// CaseInsensitiveMatch reports whether Path is compared case-insensitively.
// An explicit case_insensitive wins. Otherwise exceptions that restrict access
// (block, ip_rules, or only limits: rate_limit, body_size_limit,
// login_protection, restrictsAccess) fold case, so "/Admin" cannot slip past
// a "/admin" block or "/API/Login" past a "/api/login" limit on a
// case-insensitive backend (IIS, Express, ASP.NET), while engine-disable /
// tuning exceptions stay case-sensitive so existing exceptions are not
// silently widened. The limits of an exception that also exempts are matched
// on their own, case-folded reading.
func (e *PathExceptionConfig) CaseInsensitiveMatch() bool {
	if e.CaseInsensitive != nil {
		return *e.CaseInsensitive
	}
	return e.restrictsAccess()
}

// pathExceptionRegexSource returns the RE2 source a regex exception compiles
// to: the pattern itself, or the pattern under a leading (?i) flag when the
// exception matches case-insensitively. A top-level (?i) covers every
// alternative of the pattern.
func pathExceptionRegexSource(pattern string, fold bool) string {
	if fold {
		return "(?i)" + pattern
	}
	return pattern
}

// LoadResult holds RuleMap, Thresholds, and WAF options loaded from file.
type LoadResult struct {
	RuleMap                  RuleMap
	BlockThreshold           int
	LogThreshold             int
	RequestBodyLimit         int                     // 0 = not set
	RequestBodyInMemoryLimit int                     // 0 = not set, then use RequestBodyLimit
	ResponseBodyLimit        int                     // 0 = not set, response body not inspected
	SIEM                     *SIEMConfig             // nil = SIEM disabled
	BlockPolicy              *BlockPolicyConfig      // nil = policy disabled
	FastScan                 *SSRFBlocklistConfig    // nil = use defaults (XSS semantic enabled); deprecated field name kept for compat
	SSRFBlocklist            *SSRFBlocklistConfig    // preferred alias for FastScan field
	Geo                      *GeoConfig              // nil = no geoblocking
	L7Flood                  *L7FloodConfig          // nil = L7 flood protection disabled
	BotProtection            *BotProtectionConfig    // nil = bot protection disabled
	SemanticPolicies         *SemanticPoliciesConfig // nil = all engines use defaults
	PathExceptions           []PathExceptionConfig   // nil = no per-path exceptions
	Challenge                *ChallengeConfig        // nil = challenge disabled
	ContentScan              *ContentScanConfig      // nil = content scan disabled / default

	// ignored lists stored values the parser dropped instead of failing the
	// whole config (an agent must keep serving an old stored bundle): an
	// out-of-range base_score on an engine key, a path rule_override
	// threshold outside 1–9999. ValidateRulesJSON logs them;
	// ValidateRulesJSONForSave rejects them.
	ignored []ignoredValue
}
