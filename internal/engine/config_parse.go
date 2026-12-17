package engine

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

func parseRuleMapJSON(data []byte) (*LoadResult, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	res := &LoadResult{BlockThreshold: DefaultBlockThreshold, LogThreshold: DefaultLogThreshold}
	if t, ok := takeKey(raw, "thresholds"); ok {
		res.BlockThreshold, res.LogThreshold = parseThresholds(t)
	}
	if v, ok := takeKey(raw, "request_body_limit"); ok {
		res.RequestBodyLimit = parseByteSizeFromJSON(v)
	}
	if v, ok := takeKey(raw, "request_body_in_memory_limit"); ok {
		res.RequestBodyInMemoryLimit = parseByteSizeFromJSON(v)
	}
	if v, ok := takeKey(raw, "response_body_limit"); ok {
		res.ResponseBodyLimit = parseByteSizeFromJSON(v)
	}
	if v, ok := takeKey(raw, "siem"); ok {
		res.SIEM = decodeSection[SIEMConfig](v)
	}
	if v, ok := takeKey(raw, "block_policy"); ok {
		if b := decodeSection[BlockPolicyConfig](v); b != nil {
			normalizeBlockPolicy(b)
			res.BlockPolicy = b
		}
	}
	for _, key := range []string{"ssrf", "fast_scan"} {
		if v, ok := takeKey(raw, key); ok {
			res.SSRFBlocklist = decodeSection[SSRFBlocklistConfig](v)
			break
		}
	}
	res.FastScan = res.SSRFBlocklist
	if v, ok := takeKey(raw, "geo"); ok {
		res.Geo = decodeSection[GeoConfig](v)
	}
	if v, ok := takeKey(raw, "l7_flood"); ok {
		if f := decodeSection[L7FloodConfig](v); f != nil {
			res.ignored = append(res.ignored, normalizeL7Flood(f)...)
			res.L7Flood = f
		}
	}
	if v, ok := takeKey(raw, "bot_protection"); ok {
		if b := decodeSection[BotProtectionConfig](v); b != nil {
			applyBotDefaults(b)
			res.BotProtection = b
			PrepareBotProtection(b)
		}
	}
	if v, ok := takeKey(raw, "semantic_policies"); ok {
		sp, ignored, err := parseSemanticPolicies(v)
		if err != nil {
			return nil, err
		}
		res.ignored = append(res.ignored, ignored...)
		res.SemanticPolicies = sp
	}
	if v, ok := takeKey(raw, "challenge"); ok {
		if c := decodeSection[ChallengeConfig](v); c != nil {
			applyChallengeDefaults(c)
			res.Challenge = c
		}
	}
	if v, ok := takeKey(raw, "content_scan"); ok {
		cs, err := parseContentScan(v)
		if err != nil {
			return nil, err
		}
		res.ContentScan = cs
	}
	if v, ok := takeKey(raw, "path_exceptions"); ok {
		exceptions, err := parsePathExceptions(v)
		if err != nil {
			return nil, err
		}
		res.PathExceptions = exceptions
	}

	cfg, err := parseCategories(raw)
	if err != nil {
		return nil, err
	}
	res.ignored = append(res.ignored, sanitizePathOverrides(res.PathExceptions, cfg)...)
	res.RuleMap = buildRuleMap(cfg)
	return res, nil
}

// takeKey returns the value of key and removes it from raw, so that what stays is the legacy
// category objects at the root.
func takeKey(raw map[string]json.RawMessage, key string) (json.RawMessage, bool) {
	v, ok := raw[key]
	delete(raw, key)
	return v, ok
}

// decodeSection decodes a section of the document, or returns nil for one that does not decode:
// such a section is left out, not an error.
func decodeSection[T any](v json.RawMessage) *T {
	var out T
	if err := json.Unmarshal(v, &out); err != nil {
		return nil
	}
	return &out
}

// normalizeBlockPolicy fills what a stored policy leaves out. key_fields (array) overrides
// key_field (string); the default key is remote_addr.
func normalizeBlockPolicy(b *BlockPolicyConfig) {
	if len(b.KeyFields) == 0 {
		if b.KeyField != "" {
			b.KeyFields = []string{strings.TrimSpace(b.KeyField)}
		} else {
			b.KeyFields = []string{"remote_addr"}
		}
	}
	if b.BlockAfterNBlocks <= 0 {
		b.BlockAfterNBlocks = 5
	}
	if b.BlockDurationSec <= 0 {
		b.BlockDurationSec = 3600
	}
	if b.Target == "" {
		b.Target = BlockTargetWAF
	}
}

// normalizeL7Flood fills the key fields and drops the allow_ips entries that are no IP or CIDR.
func normalizeL7Flood(f *L7FloodConfig) []ignoredValue {
	if len(f.KeyFields) == 0 && f.KeyField != "" {
		f.KeyFields = []string{strings.TrimSpace(f.KeyField)}
	}
	if len(f.KeyFields) == 0 {
		f.KeyFields = []string{"remote_addr"}
	}
	// An invalid entry is dropped, not fatal: an agent keeps serving
	// the bundle (ValidateRulesJSONForSave rejects it).
	var ignored []ignoredValue
	var valid []string
	for i, entry := range f.AllowIPs {
		if validIPOrCIDR(entry) {
			valid = append(valid, entry)
			continue
		}
		ignored = append(ignored, ignoredValue{
			key: fmt.Sprintf("l7_flood.allow_ips[%d]", i), value: strconv.Quote(entry),
			want: "an IP or CIDR (e.g. 1.2.3.4, 10.0.0.0/8)", fallback: "the entry exempts no client",
		})
	}
	f.AllowIPs = valid
	return ignored
}

// applyBotDefaults sets the default mode and score and puts the default blocklists before the
// user's entries.
func applyBotDefaults(b *BotProtectionConfig) {
	if b.Mode == "" {
		b.Mode = "log"
	}
	if b.BaseScore <= 0 {
		b.BaseScore = 100
	}
	// UA blocklist = default (security-data/user-agents/bot.txt) + user entries.
	b.UABlocklist = mergeBlocklist(DefaultBadBotUABlocklist(), b.UABlocklist, false)
	// JA4 blocklist = default (security-data/ja4/ja4.txt or built-in) + user entries.
	b.JA4Blocklist = mergeBlocklist(DefaultJA4Blocklist(), b.JA4Blocklist, true)
	// JA3 blocklist = default (security-data/ja3/ja3.txt) + user entries.
	b.JA3Blocklist = mergeBlocklist(DefaultJA3Blocklist(), b.JA3Blocklist, true)
}

// mergeBlocklist returns the defaults, always included, followed by the user entries that are
// new. With normalize the entries are trimmed and lowercased first (fingerprint hashes); a UA
// pattern is kept as written.
func mergeBlocklist(defaults, user []string, normalize bool) []string {
	seen := make(map[string]struct{})
	for _, p := range defaults {
		seen[p] = struct{}{}
	}
	out := append([]string{}, defaults...)
	for _, p := range user {
		if normalize {
			p = strings.TrimSpace(strings.ToLower(p))
		}
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func parseSemanticPolicies(v json.RawMessage) (*SemanticPoliciesConfig, []ignoredValue, error) {
	var policies map[string]json.RawMessage
	if err := json.Unmarshal(v, &policies); err != nil {
		return nil, nil, fmt.Errorf("semantic_policies: %w", err)
	}
	var sp SemanticPoliciesConfig
	if err := json.Unmarshal(v, &sp); err != nil {
		return nil, nil, fmt.Errorf("semantic_policies: %w", err)
	}
	var ignored []ignoredValue
	ignored = append(ignored, dropOutOfRangeBaseScores("semantic_policies", sp.SQL, sp.XSS, sp.CMD, sp.PHP, sp.Python, sp.LFI, sp.SSRF, sp.Java)...)
	ignored = append(ignored, dropOutOfRangeDetectorBaseScores("semantic_policies", sp.JWT, sp.GraphQL)...)
	ignored = append(ignored, dropUnknownActions("semantic_policies", sp.engineEntries())...)
	switch sp.OnUninspected {
	case "", OnUninspectedLog, OnUninspectedBlock:
	default:
		ignored = append(ignored, ignoredValue{
			key: "semantic_policies.on_uninspected", value: strconv.Quote(sp.OnUninspected),
			want: `"log" or "block"`, fallback: "log",
		})
		sp.OnUninspected = ""
	}
	return &sp, ignored, nil
}

// applyChallengeDefaults fills the challenge type, cookie lifetime, trigger and block page
// templates a stored config leaves out, then prepares it.
func applyChallengeDefaults(c *ChallengeConfig) {
	// Any other value (empty, "js", a typo) is served and verified as the
	// JS challenge by the agent's default branches; make that explicit so
	// the stage-2 puzzle check (== ChallengeTypeJS) agrees with them.
	switch c.Type {
	case ChallengeTypeTurnstile, ChallengeTypeHCaptcha, ChallengeTypeClickPuzzle, ChallengeTypeAdaptive:
	default:
		c.Type = ChallengeTypeJS
	}
	if c.CookieTTLSec <= 0 {
		c.CookieTTLSec = 3600
	}
	if c.Trigger == "" {
		c.Trigger = "always"
	}
	if len(c.GoodBotAllowlist) == 0 {
		c.GoodBotAllowlist = DefaultGoodBotAllowlist
	}
	if c.CustomJSChallengeHTML == "" {
		c.CustomJSChallengeHTML = DefaultCustomJSChallengeHTML
	}
	if c.CustomClickPuzzleHTML == "" {
		c.CustomClickPuzzleHTML = DefaultCustomClickPuzzleHTML
	}
	if c.CustomIPRepBlockHTML == "" {
		c.CustomIPRepBlockHTML = DefaultCustomIPRepBlockHTML
	}
	if c.CustomBlockHTML == "" {
		c.CustomBlockHTML = DefaultCustomBlockHTML
	}
	if c.CustomPolicyBlockHTML == "" {
		c.CustomPolicyBlockHTML = DefaultCustomPolicyBlockHTML
	}
	if c.CustomGeoBlockHTML == "" {
		c.CustomGeoBlockHTML = DefaultCustomGeoBlockHTML
	}
	// JSON templates
	if c.CustomWAFBlockJSON == "" {
		c.CustomWAFBlockJSON = DefaultWAFBlockJSON
	}
	if c.CustomPolicyBlockJSON == "" {
		c.CustomPolicyBlockJSON = DefaultPolicyBlockJSON
	}
	if c.CustomGeoBlockJSON == "" {
		c.CustomGeoBlockJSON = DefaultGeoBlockJSON
	}
	if c.CustomIPRepBlockJSON == "" {
		c.CustomIPRepBlockJSON = DefaultIPRepBlockJSON
	}
	// XML templates
	if c.CustomWAFBlockXML == "" {
		c.CustomWAFBlockXML = DefaultWAFBlockXML
	}
	if c.CustomPolicyBlockXML == "" {
		c.CustomPolicyBlockXML = DefaultPolicyBlockXML
	}
	if c.CustomGeoBlockXML == "" {
		c.CustomGeoBlockXML = DefaultGeoBlockXML
	}
	if c.CustomIPRepBlockXML == "" {
		c.CustomIPRepBlockXML = DefaultIPRepBlockXML
	}
	PrepareChallengeCfg(c)
}

func parseContentScan(v json.RawMessage) (*ContentScanConfig, error) {
	cs := *DefaultContentScanConfig()
	cs.Enabled = false
	if err := json.Unmarshal(v, &cs); err != nil {
		return nil, fmt.Errorf("content_scan: %w", err)
	}
	if err := cs.prepare(); err != nil {
		return nil, err
	}
	return &cs, nil
}

func parsePathExceptions(v json.RawMessage) ([]PathExceptionConfig, error) {
	var arr []PathExceptionConfig
	if err := json.Unmarshal(v, &arr); err != nil {
		return nil, fmt.Errorf("path_exceptions: %w", err)
	}
	for i := range arr {
		if arr[i].Match == "" {
			arr[i].Match = "prefix"
		}
		if arr[i].Match == "regex" {
			fold := arr[i].CaseInsensitiveMatch()
			if re, err := regexp.Compile(pathExceptionRegexSource(arr[i].Path, fold)); err == nil {
				arr[i].compiledRegex = re
				arr[i].compiledRegexFold = fold
			}
			// Limits match case-insensitively.
			if !fold && arr[i].hasLimits() && arr[i].limitCaseInsensitive() {
				if re, err := regexp.Compile(pathExceptionRegexSource(arr[i].Path, true)); err == nil {
					arr[i].compiledFoldRegex = re
				}
			}
		}
	}
	// Sort by specificity: exact > prefix (longer first) > regex.
	// This ensures more specific paths take priority over catch-all
	// prefixes like "/" regardless of the order they were saved in.
	sort.SliceStable(arr, func(i, j int) bool {
		mi, mj := arr[i].Match, arr[j].Match
		// exact always beats prefix and regex
		if mi == "exact" && mj != "exact" {
			return true
		}
		if mj == "exact" && mi != "exact" {
			return false
		}
		// both prefix or both regex — longer path is more specific
		return len(arr[i].Path) > len(arr[j].Path)
	})
	return arr, nil
}

// parseCategories reads the "categories" block, or the legacy category objects that are left at
// the root of raw.
func parseCategories(raw map[string]json.RawMessage) (CategoryConfig, error) {
	var userCategories map[string]json.RawMessage
	if v, ok := takeKey(raw, "categories"); ok {
		if err := json.Unmarshal(v, &userCategories); err != nil {
			return nil, err
		}
	}
	if len(userCategories) > 0 {
		return categoriesWithDefaults(userCategories, true)
	}
	// Legacy format: category objects at the root (Method, LFI, XSS, ...).
	// Malformed root keys were always ignored here, and still are.
	cfg, _ := categoriesWithDefaults(raw, false)
	return cfg, nil
}

// sanitizePathOverrides drops the out-of-range values of the per-path overrides.
func sanitizePathOverrides(exceptions []PathExceptionConfig, cfg CategoryConfig) []ignoredValue {
	var ignored []ignoredValue
	for i := range exceptions {
		exc := &exceptions[i]
		at := fmt.Sprintf("path_exceptions[%d]", i)
		if ov := exc.SemanticOverride; ov != nil {
			ignored = append(ignored, dropOutOfRangeBaseScores(at+".semantic_override", ov.SQL, ov.XSS, ov.CMD, ov.PHP, ov.Python, ov.LFI, ov.SSRF, ov.Java)...)
			ignored = append(ignored, dropOutOfRangeDetectorBaseScores(at+".semantic_override", ov.JWT, ov.GraphQL)...)
			ignored = append(ignored, dropUnknownActions(at+".semantic_override", ov.engineEntries())...)
		}
		if ro := exc.RuleOverride; ro != nil {
			ignored = append(ignored, sanitizeRuleOverride(at+".rule_override", ro, cfg)...)
		}
	}
	return ignored
}

func buildRuleMap(cfg CategoryConfig) RuleMap {
	out := make(RuleMap)
	for prefix, catName := range prefixToCategory {
		meta, ok := cfg[catName]
		if !ok {
			continue // unreachable: categoriesWithDefaults holds every default category
		}
		if meta.Disabled {
			// "disabled": true leaves the category out of the RuleMap, and the engine that reads its
			// base score keeps the default. An engine is switched off by base_score 0 or its own
			// policy.
			continue
		}
		out[prefix] = RuleMeta{
			Category:    catName,
			BaseScore:   meta.BaseScore,
			Sensitivity: meta.Sensitivity,
			Confidence:  meta.Confidence,
		}
	}
	return out
}

// LoadRuleMapFromJSON parses rules from JSON bytes (same format as rules.json). For per-project config from DB.
func LoadRuleMapFromJSON(data []byte) (*LoadResult, error) {
	return parseRuleMapJSON(data)
}

// defaultCategoriesJSON holds the category scores the semantic engines still read through the rule map. The
// default document does not carry them (a saved document holds no category score), so they live here.
const defaultCategoriesJSON = `{"LFI":{"base_score":180},"PHP":{"base_score":190},"RCE":{"base_score":200},"SSRF":{"base_score":180},"XSS":{"base_score":150},"Java":{"base_score":190},"SQLi":{"base_score":180},"Python":{"base_score":190},"ProtocolAttack":{"base_score":100}}`

// defaultCategories is defaultCategoriesJSON parsed once: the value every category a rules JSON
// leaves out falls back to, and the built-in base score of the semantic engines that used to borrow a
// category's. Callers must not modify the returned map.
var defaultCategories = sync.OnceValue(func() CategoryConfig {
	var cats CategoryConfig
	if err := json.Unmarshal([]byte(defaultCategoriesJSON), &cats); err != nil || len(cats) == 0 {
		panic("engine: default categories are not valid JSON")
	}
	return cats
})

// categoriesWithDefaults returns the categories a rules JSON asks for, laid
// over DefaultRulesJSON's (absent means default, never
// off). A category the JSON does not list keeps its default, and a listed one
// keeps the default of every field it omits; only an explicit
// "disabled": true or "base_score": 0 turns a category off.
//
// strict is the "categories" block: every entry must decode, and names that
// are not categories of the default document are decoded (so malformed input is still rejected)
// but never reach the RuleMap. Non-strict is the legacy format with category
// objects at the root, where only category names are read and an entry that
// does not decode is skipped, as it always was.
func categoriesWithDefaults(user map[string]json.RawMessage, strict bool) (CategoryConfig, error) {
	defaults := defaultCategories()
	out := make(CategoryConfig, len(defaults)+len(user))
	for name, meta := range defaults {
		out[name] = meta
	}
	for name, v := range user {
		meta, known := defaults[name]
		if !strict && !known {
			continue
		}
		if err := json.Unmarshal(v, &meta); err != nil {
			if strict {
				return nil, fmt.Errorf("categories.%s: %w", name, err)
			}
			continue
		}
		out[name] = meta
	}
	return out, nil
}

// parseThresholds reads the "thresholds" block (absent means default,
// never off). An omitted key keeps its default, so {} is 150/80 and not 0/0.
// The agent already mapped a threshold of 0 or less to the default, so this
// changes what LoadResult reports (audit metadata), not the
// verdict. An omitted log threshold is capped at an explicit block
// threshold, so a block-only config that validated while the missing log key
// read as 0 still validates.
// Explicit values, 0 included, are kept; a block that does not decode keeps
// both defaults, as before.
func parseThresholds(v json.RawMessage) (block, logT int) {
	var th struct {
		Block *int `json:"block"`
		Log   *int `json:"log"`
	}
	if err := json.Unmarshal(v, &th); err != nil {
		return DefaultBlockThreshold, DefaultLogThreshold
	}
	block, logT = DefaultBlockThreshold, DefaultLogThreshold
	if th.Block != nil {
		block = *th.Block
	}
	if th.Log != nil {
		logT = *th.Log
	} else {
		logT = min(logT, block)
	}
	return block, logT
}

// parseByteSizeFromJSON accepts JSON number (bytes) or string "1M", "512K", "1G".
func parseByteSizeFromJSON(v json.RawMessage) int {
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		return parseByteSize(s)
	}
	var n int
	if err := json.Unmarshal(v, &n); err == nil && n > 0 {
		return n
	}
	return 0
}

func parseByteSize(s string) int {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0
	}
	mult := 1
	if strings.HasSuffix(s, "K") {
		mult = 1024
		s = s[:len(s)-1]
	} else if strings.HasSuffix(s, "M") {
		mult = 1024 * 1024
		s = s[:len(s)-1]
	} else if strings.HasSuffix(s, "G") {
		mult = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0
	}
	return n * mult
}
