package engine

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// What a save refuses that a stored document may still carry. The agent and ValidateRulesJSON stay
// lenient, so an old document loads; ValidateRulesJSONForSave runs these checks on the normalized
// document, so the legacy keys it rewrites never trigger them.

// engineKeys are the twenty engine keys of a semantic_policies block and of a path semantic_override.
var engineKeys = []string{
	"sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java",
	"nosql", "ssti", "xxe", "deser", "ldap", "proto_pollution",
	"jwt", "graphql",
	"header_injection", "open_redirect", "prompt_injection", "anomaly",
}

// semanticPoliciesKeys are the keys a save accepts in a semantic_policies block: the engine keys,
// inspection_off, scan_all_headers, on_uninspected, record_weak_detections and on_decompress_limit.
var semanticPoliciesKeys = append(slices.Clone(engineKeys), "inspection_off", "scan_all_headers", "on_uninspected", "record_weak_detections", "on_decompress_limit")

// switchOnlyEngines read "disabled" and "action" and nothing else: they have no thresholds.
var switchOnlyEngines = []string{"header_injection", "open_redirect", "prompt_injection", "anomaly"}

// scoreOnlyEngines read "disabled" and "action": they have no evidence thresholds.
var scoreOnlyEngines = []string{"jwt", "graphql"}

// Range of bot_protection.score_threshold, and the top of l7_flood.max_requests_per_address.
const (
	minBotScoreThreshold  = 1
	maxBotScoreThreshold  = 9999
	maxRequestsPerAddress = 1_000_000
)

// validateCurrentKeys refuses a value of record_weak_detections, geo.block_unknown_country,
// bot_protection.score_threshold, bot_protection.good_bots, challenge.page_status or
// l7_flood.max_requests_per_address of the wrong type or out of range, naming the key. It runs before the
// parse, whose own message for a wrong type names a Go field. data must be a normalized rules_json.
func validateCurrentKeys(data []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return nil
	}
	for _, k := range foldKeys(top, "semantic_policies") {
		var sp map[string]json.RawMessage
		if json.Unmarshal(top[k], &sp) != nil {
			continue
		}
		for _, rk := range foldKeys(sp, "record_weak_detections") {
			var on bool
			if string(sp[rk]) != "null" && json.Unmarshal(sp[rk], &on) != nil {
				return fmt.Errorf("semantic_policies.record_weak_detections must be true or false, got %s", sp[rk])
			}
		}
	}
	// A value that is no whole number would drop the whole block policy when it is read.
	for _, k := range foldKeys(top, "block_policy") {
		var bp map[string]json.RawMessage
		if json.Unmarshal(top[k], &bp) != nil {
			continue
		}
		for _, wk := range foldKeys(bp, "count_window_sec") {
			var n int
			if json.Unmarshal(bp[wk], &n) != nil {
				return fmt.Errorf("block_policy.count_window_sec must be a whole number of seconds, got %s", bp[wk])
			}
		}
	}
	for _, k := range foldKeys(top, "geo") {
		var g map[string]json.RawMessage
		if json.Unmarshal(top[k], &g) != nil {
			continue
		}
		for _, uk := range foldKeys(g, "block_unknown_country") {
			var on bool
			if string(g[uk]) != "null" && json.Unmarshal(g[uk], &on) != nil {
				return fmt.Errorf("geo.block_unknown_country must be true or false, got %s", g[uk])
			}
		}
	}
	for _, k := range foldKeys(top, "bot_protection") {
		var bot map[string]json.RawMessage
		if json.Unmarshal(top[k], &bot) != nil {
			continue
		}
		for _, gk := range foldKeys(bot, "good_bots") {
			if string(bot[gk]) == "null" {
				continue
			}
			if err := checkGoodBots(bot[gk]); err != nil {
				return err
			}
		}
		for _, tk := range foldKeys(bot, "score_threshold") {
			var n int
			if string(bot[tk]) == "null" {
				continue
			}
			if json.Unmarshal(bot[tk], &n) != nil || n < minBotScoreThreshold || n > maxBotScoreThreshold {
				return fmt.Errorf("bot_protection.score_threshold must be a whole number from %d to %d, got %s", minBotScoreThreshold, maxBotScoreThreshold, bot[tk])
			}
		}
	}
	for _, k := range foldKeys(top, "challenge") {
		var challenge map[string]json.RawMessage
		if json.Unmarshal(top[k], &challenge) != nil {
			continue
		}
		for _, pk := range foldKeys(challenge, "page_status") {
			if v := string(challenge[pk]); v != "null" && v != "200" && v != "403" {
				return fmt.Errorf("challenge.page_status must be 200 or 403, got %s", v)
			}
		}
	}
	for _, k := range foldKeys(top, "l7_flood") {
		var flood map[string]json.RawMessage
		if json.Unmarshal(top[k], &flood) != nil {
			continue
		}
		for _, ak := range foldKeys(flood, "max_requests_per_address") {
			var n int
			if string(flood[ak]) != "null" && (json.Unmarshal(flood[ak], &n) != nil || n < 0 || n > maxRequestsPerAddress) {
				return fmt.Errorf("l7_flood.max_requests_per_address must be a whole number from 0 to %d, got %s", maxRequestsPerAddress, flood[ak])
			}
		}
	}
	return nil
}

// validateSaveKeys refuses unknown keys under semantic_policies and every engine field that has no
// effect, in semantic_policies and in each path semantic_override. data must be a normalized rules_json;
// a document that does not parse is left to other checks.
func validateSaveKeys(data []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return nil
	}
	for _, k := range foldKeys(top, "semantic_policies") {
		var sp map[string]json.RawMessage
		if json.Unmarshal(top[k], &sp) != nil {
			continue
		}
		if err := checkEngineKeys("semantic_policies", sp, true); err != nil {
			return err
		}
	}
	for _, k := range foldKeys(top, "path_exceptions") {
		var exceptions []map[string]json.RawMessage
		if json.Unmarshal(top[k], &exceptions) != nil {
			continue
		}
		for i, exc := range exceptions {
			for _, ok := range foldKeys(exc, "semantic_override") {
				var ov map[string]json.RawMessage
				if json.Unmarshal(exc[ok], &ov) != nil {
					continue
				}
				if err := checkEngineKeys(fmt.Sprintf("path_exceptions[%d].semantic_override", i), ov, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkEngineKeys checks one semantic_policies or semantic_override object. Unknown keys are refused
// only when unknown is set: a semantic_override refuses them at parse
// (PathSemanticOverride.UnmarshalJSON).
func checkEngineKeys(at string, block map[string]json.RawMessage, unknown bool) error {
	keys := make([]string, 0, len(block))
	for key := range block {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if unknown && !slices.Contains(semanticPoliciesKeys, key) {
			return fmt.Errorf("%s.%s is not a known key; remove it", at, key)
		}
		var noEffect []string
		var takes string
		switch {
		case slices.Contains(switchOnlyEngines, key), slices.Contains(scoreOnlyEngines, key):
			noEffect, takes = []string{"block_threshold", "soft_threshold"}, `only "disabled" and "action"`
		default:
			continue
		}
		var policy map[string]json.RawMessage
		if json.Unmarshal(block[key], &policy) != nil {
			continue
		}
		for _, field := range noEffect {
			for _, pk := range foldKeys(policy, field) {
				if string(policy[pk]) != "null" {
					return fmt.Errorf("%s.%s.%s has no effect (this engine takes %s); remove it", at, key, pk, takes)
				}
			}
		}
	}
	return nil
}

// fieldRuleSources are the parts of a request a field rule can name; empty means any.
var fieldRuleSources = []string{"", "any", "body.json", "json", "form", "urlencoded", "multipart"}

// checkPathSettings refuses, in the path exceptions of a save, a value that would have no effect. A
// stored value passes unchanged.
func checkPathSettings(list []PathExceptionConfig, stored *StoredValues) error {
	for i := range list {
		match := matchKind(list[i].Match)
		if why := unmatchablePath(match, list[i].Path); why != "" && !stored.holds(storedMatchPath, match+" "+list[i].Path) {
			return fmt.Errorf("path_exceptions[%d].path %q can never match: %s", i, list[i].Path, why)
		}
		// The length is checked with the rest of the rule; a key that is not hex leaves the field as it is.
		for _, k := range list[i].aesKeys() {
			if _, err := hex.DecodeString(k.value); err != nil && !stored.holds(storedPathKey, k.value) {
				return fmt.Errorf("path_exceptions[%d].%s must be 64 hex chars (AES-256)", i, k.name)
			}
		}
		for j, fr := range list[i].FieldRules {
			// The agent applies a rule with another source to nothing.
			if !slices.Contains(fieldRuleSources, strings.ToLower(fr.Source)) && !stored.holds(storedFieldSource, fr.Source) {
				return fmt.Errorf("path_exceptions[%d].field_rules[%d].source must be one of any, body.json, form, urlencoded, multipart; got %q", i, j, fr.Source)
			}
		}
		if ip := list[i].IPRules; ip != nil {
			// The agent skips an entry it cannot read.
			for _, entry := range ip.IPs {
				if !validIPOrCIDR(entry) && !stored.holds(storedPathIP, entry) {
					return fmt.Errorf("path_exceptions[%d].ip_rules.ips: not a valid IP or CIDR: %q (e.g. 1.2.3.4, 10.0.0.0/8)", i, entry)
				}
			}
		}
	}
	return nil
}

// matchKind is the match type of a path exception; the default is prefix.
func matchKind(match string) string {
	if match == "" {
		return "prefix"
	}
	return match
}

var (
	dotSegment    = regexp.MustCompile(`/\.\.?(/|$)`)
	percentEscape = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
)

// unmatchablePath says why no request path fits the pattern, "" when one can. A rule is compared with the
// path as the agent cleans it: decoded, without ";" parameters, "." and "..", repeated or trailing "/".
func unmatchablePath(match, path string) string {
	switch match {
	case "regex":
		if !strings.HasSuffix(path, "/$") || strings.Contains(path, "|") {
			return ""
		}
		if re, err := regexp.Compile(path); err == nil && !re.MatchString("/") {
			return `no request path but "/" ends with "/"`
		}
		return ""
	case "prefix":
		// A prefix is compared without its trailing "/".
		if path = strings.TrimRight(path, "/"); path == "" {
			return ""
		}
	}
	switch {
	case !strings.HasPrefix(path, "/"):
		return `a request path starts with "/"`
	case strings.Contains(path, "//"):
		return `repeated "/" are removed from a request path`
	case match == "exact" && len(path) > 1 && strings.HasSuffix(path, "/"):
		return `the trailing "/" is removed from a request path`
	case dotSegment.MatchString(path):
		return `"." and ".." segments are resolved in a request path`
	case strings.Contains(path, ";"):
		return `";" and what follows it in a segment are removed from a request path`
	case percentEscape.MatchString(path):
		return "request paths are compared decoded, so write the characters instead of %XX"
	}
	return ""
}

type namedKey struct{ name, value string }

// aesKeys are the keys the exception encrypts or decrypts with.
func (e *PathExceptionConfig) aesKeys() []namedKey {
	var keys []namedKey
	add := func(name, value string) {
		if value != "" {
			keys = append(keys, namedKey{name, value})
		}
	}
	for j, r := range e.FieldRules {
		if r.Action == "encrypt_aes" || r.Action == "decrypt_aes" {
			add(fmt.Sprintf("field_rules[%d].aes_key", j), r.AESKey)
		}
	}
	add("response_decrypt_aes", e.ResponseDecryptAES)
	for j, r := range e.ResponseFieldRules {
		add(fmt.Sprintf("response_field_rules[%d].aes_key", j), r.AESKey)
	}
	return keys
}
