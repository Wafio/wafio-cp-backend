package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"regexp/syntax"
	"strings"

	"github.com/wafio/wafio-cp-backend/shared/geo"
)

// ValidateRulesJSON parses rules_json and validates ranges/format the way the
// WAF agent does for every bundle: a stored value the
// parser drops rather than failing the whole config (LoadResult.ignored; an
// out-of-range engine base_score, a path rule_override threshold
// outside 1–9999) is logged, not rejected, so an upgraded agent keeps serving
// an old stored bundle. Control-plane saves use ValidateRulesJSONForSave.
// Returns error suitable for API response.
func ValidateRulesJSON(data []byte) error {
	res, err := validateRules(data, false, &StoredValues{values: map[storedValue]bool{}})
	if err != nil || res == nil {
		return err
	}
	for _, iv := range res.ignored {
		log.Printf("rules_json: %s = %s ignored (must be %s); %s", iv.key, iv.value, iv.want, iv.fallback)
	}
	return nil
}

// ValidateRulesJSONForSave is ValidateRulesJSON for a control-plane save, run on the
// normalized document so a legacy key (NormalizeRulesJSON) is never refused: every
// value the parser would drop is an error, and so are an unknown key under
// semantic_policies, an engine field that has no effect (validateSaveKeys), a current key of the
// wrong type or out of range (validateCurrentKeys), a regex path exception over
// maxPathRegexProgram and a User-Agent list or tuning target over its limits. Returns error
// suitable for API response.
func ValidateRulesJSONForSave(data []byte) error {
	return ValidateRulesJSONReplacing(data, nil)
}

// ValidateRulesJSONReplacing is ValidateRulesJSONForSave for a save over a stored config, whose
// values pass unchanged.
func ValidateRulesJSONReplacing(data []byte, stored *StoredValues) error {
	normalized, _ := NormalizeRulesJSON(data)
	if err := validateCurrentKeys(normalized); err != nil {
		return err
	}
	if err := checkUAPatterns(normalized, stored); err != nil {
		return err
	}
	res, err := validateRules(normalized, true, stored)
	if err != nil || res == nil {
		return err
	}
	if err := checkPathSettings(res.PathExceptions, stored); err != nil {
		return err
	}
	if len(res.ignored) > 0 {
		iv := res.ignored[0]
		return fmt.Errorf("%s must be %s", iv.key, iv.want)
	}
	return validateSaveKeys(normalized)
}

// validateRules is the part of validation both sides share: bound the path exceptions, parse,
// reject keys that differ only in case, then check ranges and formats.
func validateRules(data []byte, save bool, stored *StoredValues) (*LoadResult, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if err := checkPathExceptions(data, save, stored); err != nil {
		return nil, err
	}
	res, err := LoadRuleMapFromJSON(data)
	if err != nil {
		return nil, fmt.Errorf("rules_json invalid: %w", err)
	}
	if err := checkFoldedDuplicateKeys(data); err != nil {
		return nil, err
	}
	if err := validateLoadResult(res, data, stored); err != nil {
		return nil, err
	}
	return res, nil
}

// validateLoadResult checks thresholds, block_policy, categories, body limits, geo, siem.
func validateLoadResult(r *LoadResult, raw []byte, stored *StoredValues) error {
	if err := validateThresholds(r); err != nil {
		return err
	}
	if err := validateBlockPolicy(r.BlockPolicy); err != nil {
		return err
	}
	if err := validateCategories(r.RuleMap); err != nil {
		return err
	}
	if err := validateBodyLimits(r); err != nil {
		return err
	}
	if err := validateBotProtection(r.BotProtection); err != nil {
		return err
	}
	if err := validateGeo(r.Geo); err != nil {
		return err
	}
	if err := validateL7Flood(r.L7Flood); err != nil {
		return err
	}
	if err := validateSIEM(r.SIEM); err != nil {
		return err
	}
	if err := validateSemanticPolicies(r.SemanticPolicies); err != nil {
		return err
	}
	if err := validatePathExceptions(r.PathExceptions, stored); err != nil {
		return err
	}
	// Validate raw body limits strings from raw JSON so we can reject invalid format
	return validateBodyLimitsFromRaw(raw)
}

const (
	maxThresholdScore = 9999
	maxBodyBytes      = 1024 * 1024 * 1024 // 1G
	maxPathExceptions = 50
	maxPathLen        = 500
	// A plain 500-character path pattern needs about 1000 instructions, over the limit of a rule condition.
	maxPathRegexProgram = 2048
)

// checkUAPatterns bounds the User-Agent lists of a save.
func checkUAPatterns(data []byte, stored *StoredValues) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return nil
	}
	cost := 0
	for _, l := range uaListsOf(top) {
		joined := &cost
		if !l.joined {
			joined = nil
		}
		if err := checkUAList(l.name, l.entries, joined, stored); err != nil {
			return err
		}
	}
	return nil
}

// checkPathExceptions bounds the exceptions before anything else reads them. A save also holds every
// new regex path to the program budget and bounds the new tuning targets; a stored document over
// either still loads.
func checkPathExceptions(data []byte, save bool, stored *StoredValues) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return nil
	}
	list := pathLimits(top)
	if len(list) > maxPathExceptions {
		return fmt.Errorf("path_exceptions: max %d exceptions allowed (got %d)", maxPathExceptions, len(list))
	}
	cost := 0 // the class cost of every new regex of the list
	for i, e := range list {
		if len(e.Path) > maxPathLen {
			return fmt.Errorf("path_exceptions[%d].path too long (max %d bytes)", i, maxPathLen)
		}
		if !save {
			skipSlowParses(e, &cost, stored)
			continue
		}
		if e.Match == "regex" && !stored.holds(storedPath, e.Path) {
			cost += classCost(e.Path)
			err := checkClassCost(cost)
			if err == nil {
				_, err = regexProgram(e.Path, maxPathRegexProgram)
			}
			if err != nil {
				return fmt.Errorf("path_exceptions[%d].path invalid regex: %w", i, err)
			}
		}
		if e.Tuning != nil {
			err := checkTargetSize(e.Tuning.Target, storedPathTarget, &cost, stored)
			if err == nil {
				err = checkTargetIsWhole(e.Tuning.Target, e.Tuning.Effect, stored)
			}
			if err != nil {
				return fmt.Errorf("path_exceptions[%d].tuning: target: %w", i, err)
			}
		}
	}
	return nil
}

// skipSlowParses marks the regexes of e that are past the class limit as not to be parsed. A parse
// then takes seconds, and a rollback runs with the config row locked.
func skipSlowParses(e pathLimit, cost *int, stored *StoredValues) {
	mark := func(kind, pattern string) {
		if *cost += classCost(pattern); *cost > maxClassCost {
			stored.values[storedValue{kind, pattern}] = true
		}
	}
	if e.Match == "regex" {
		mark(storedPath, e.Path)
	}
	if e.Tuning != nil && isRegexTarget(e.Tuning.Target) {
		for _, c := range e.Tuning.Target.Components {
			mark(storedRegexComponent, c)
		}
	}
}

func validateThresholds(r *LoadResult) error {
	if r.LogThreshold < 0 || r.LogThreshold > maxThresholdScore {
		return fmt.Errorf("thresholds.log must be 0–%d", maxThresholdScore)
	}
	if r.BlockThreshold < 0 || r.BlockThreshold > maxThresholdScore {
		return fmt.Errorf("thresholds.block must be 0–%d", maxThresholdScore)
	}
	if r.LogThreshold > r.BlockThreshold {
		return errors.New("thresholds.log must not be greater than thresholds.block")
	}
	return nil
}

func validateBlockPolicy(p *BlockPolicyConfig) error {
	if p == nil {
		return nil
	}
	if p.BlockAfterNBlocks < 1 || p.BlockAfterNBlocks > 999 {
		return errors.New("block_policy.block_after_n_blocks must be 1–999")
	}
	if p.BlockDurationSec < 1 || p.BlockDurationSec > 604800 {
		return errors.New("block_policy.block_duration_sec must be 1–604800 (max 7 days)")
	}
	if w := p.CountWindowSec; w != 0 && (w < 3600 || w > 2592000) {
		return errors.New("block_policy.count_window_sec must be 0 or 3600–2592000 (max 30 days)")
	}
	if t := p.Target; t != BlockTargetWAF && t != BlockTargetKernel {
		return errors.New("block_policy.target must be waf or kernel")
	}
	for _, k := range p.KeyFields {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !isAllowedBlockKeyField(k) {
			return fmt.Errorf("block_policy.key_fields: field not supported: %q (allowed: remote_addr, user_agent, host, request_id, or header:Header-Name)", k)
		}
	}
	return nil
}

func validateCategories(rules RuleMap) error {
	for _, meta := range rules {
		if meta.BaseScore < 0 || meta.BaseScore > 999 {
			return fmt.Errorf("categories.%s.base_score must be 0–999", meta.Category)
		}
		if meta.Sensitivity != 0 && (meta.Sensitivity < 1 || meta.Sensitivity > 3) {
			return fmt.Errorf("categories.%s.sensitivity must be 1–3 (same as project sensitivity: 1=safe, 2=balanced, 3=aggressive)", meta.Category)
		}
		if meta.Confidence < 0 || meta.Confidence > 1 {
			return fmt.Errorf("categories.%s.confidence must be 0–1", meta.Category)
		}
	}
	return nil
}

func validateBodyLimits(r *LoadResult) error {
	if r.RequestBodyLimit > 0 && r.RequestBodyLimit > maxBodyBytes {
		return errors.New("request_body_limit max 1G")
	}
	if r.RequestBodyInMemoryLimit > 0 && r.RequestBodyInMemoryLimit > maxBodyBytes {
		return errors.New("request_body_in_memory_limit max 1G")
	}
	if r.ResponseBodyLimit > 0 && r.ResponseBodyLimit > maxBodyBytes {
		return errors.New("response_body_limit max 1G")
	}
	return nil
}

func validateBotProtection(b *BotProtectionConfig) error {
	if b == nil {
		return nil
	}
	validMode := map[string]bool{"off": true, "log": true, "block": true, "score": true}
	if !validMode[b.Mode] {
		return fmt.Errorf("bot_protection.mode must be one of: off, log, block, score")
	}
	if b.BaseScore < 0 || b.BaseScore > 999 {
		return errors.New("bot_protection.base_score must be 0–999")
	}
	return nil
}

func validateGeo(g *GeoConfig) error {
	if g == nil {
		return nil
	}
	for _, c := range g.BlockCountries {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !geo.ValidCountryCode(c) {
			return fmt.Errorf("geo.block_countries: invalid country code (ISO 3166-1 alpha-2): %q", c)
		}
	}
	for _, c := range g.AllowCountries {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !geo.ValidCountryCode(c) {
			return fmt.Errorf("geo.allow_countries: invalid country code (ISO 3166-1 alpha-2): %q", c)
		}
	}
	for _, entry := range g.BlockIPs {
		if !validIPOrCIDR(entry) {
			return fmt.Errorf("geo.block_ips: not a valid IP or CIDR: %q (e.g. 1.2.3.4, 10.0.0.0/8)", entry)
		}
	}
	for _, entry := range g.AllowIPs {
		if !validIPOrCIDR(entry) {
			return fmt.Errorf("geo.allow_ips: not a valid IP or CIDR: %q (e.g. 1.2.3.4, 10.0.0.0/8)", entry)
		}
	}
	return nil
}

func validateL7Flood(f *L7FloodConfig) error {
	if f == nil || !f.Enabled {
		return nil
	}
	if f.MaxRequests < 1 || f.MaxRequests > 100000 {
		return errors.New("l7_flood.max_requests must be 1–100000")
	}
	if f.WindowSec < 1 || f.WindowSec > 86400 {
		return errors.New("l7_flood.window_sec must be 1–86400 (max 24 hours)")
	}
	for _, k := range f.KeyFields {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if !isAllowedBlockKeyField(k) {
			return fmt.Errorf("l7_flood.key_fields: field not supported: %q (allowed: remote_addr, user_agent, host, request_id, or header:Header-Name)", k)
		}
	}
	return nil
}

func validateSIEM(s *SIEMConfig) error {
	if s == nil || s.WebhookURL == "" {
		return nil
	}
	u, err := url.ParseRequestURI(s.WebhookURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("siem.webhook_url must be a valid URL (http or https)")
	}
	return nil
}

func validatePathExceptions(exceptions []PathExceptionConfig, stored *StoredValues) error {
	for i := range exceptions {
		if err := validatePathException(i, &exceptions[i], stored); err != nil {
			return err
		}
	}
	return nil
}

func validatePathException(i int, exc *PathExceptionConfig, stored *StoredValues) error {
	if err := validatePathOverrides(i, exc, stored); err != nil {
		return err
	}
	if err := validatePathPattern(i, exc, stored); err != nil {
		return err
	}
	if err := validatePathAccessRules(i, exc); err != nil {
		return err
	}
	return validatePathFieldRules(i, exc)
}

// validatePathOverrides checks the semantic override and the tuning of a path exception.
func validatePathOverrides(i int, exc *PathExceptionConfig, stored *StoredValues) error {
	if exc.SemanticOverride != nil {
		encoded, err := json.Marshal(exc.SemanticOverride)
		if err != nil {
			return err
		}
		var policies SemanticPoliciesConfig
		if err := json.Unmarshal(encoded, &policies); err != nil {
			return err
		}
		if err := validateSemanticPolicies(&policies); err != nil {
			return fmt.Errorf("path_exceptions[%d]: %w", i, err)
		}
	}
	if exc.Tuning != nil {
		// Path-rule tuning rejects scan_mode: the path's own
		// inspection_off switch owns it.
		if err := validateTuningEffect(exc.Tuning.Effect, exc.Tuning.Target, false, stored); err != nil {
			return fmt.Errorf("path_exceptions[%d].tuning: %w", i, err)
		}
	}
	return nil
}

// validatePathPattern checks the path and match type of a path exception.
func validatePathPattern(i int, exc *PathExceptionConfig, stored *StoredValues) error {
	if exc.Path == "" {
		return fmt.Errorf("path_exceptions[%d].path must not be empty", i)
	}
	switch exc.Match {
	case "", "prefix", "exact":
		// valid
	case "regex":
		if stored.holds(storedPath, exc.Path) {
			return nil
		}
		// A parse finds every error that compiling would.
		if _, err := syntax.Parse(exc.Path, syntax.Perl); err != nil {
			return fmt.Errorf("path_exceptions[%d].path invalid regex: %v", i, shortRegexError(err))
		}
	default:
		return fmt.Errorf("path_exceptions[%d].match must be 'prefix', 'exact', or 'regex' (got %q)", i, exc.Match)
	}
	return nil
}

// validatePathAccessRules checks the IP rules, block, rate limit, body size and login protection
// of a path exception.
func validatePathAccessRules(i int, exc *PathExceptionConfig) error {
	if exc.IPRules != nil {
		if exc.IPRules.Mode != "allowlist" && exc.IPRules.Mode != "blocklist" {
			return fmt.Errorf("path_exceptions[%d].ip_rules.mode must be 'allowlist' or 'blocklist'", i)
		}
		if len(exc.IPRules.IPs) == 0 {
			return fmt.Errorf("path_exceptions[%d].ip_rules.ips must not be empty when ip_rules is set", i)
		}
	}
	if exc.Block != nil {
		if exc.Block.Status != 0 && (exc.Block.Status < 400 || exc.Block.Status > 599) {
			return fmt.Errorf("path_exceptions[%d].block.status must be 400..599 (default 403)", i)
		}
		if len(exc.Block.Message) > 200 {
			return fmt.Errorf("path_exceptions[%d].block.message too long (max 200 bytes)", i)
		}
	}
	if exc.RateLimit != nil {
		if exc.RateLimit.MaxRequests < 1 || exc.RateLimit.MaxRequests > 1_000_000 {
			return fmt.Errorf("path_exceptions[%d].rate_limit.max_requests must be 1..1000000", i)
		}
		if exc.RateLimit.WindowSec < 1 || exc.RateLimit.WindowSec > 86400 {
			return fmt.Errorf("path_exceptions[%d].rate_limit.window_sec must be 1..86400", i)
		}
	}
	if exc.BodySizeLimit < 0 {
		return fmt.Errorf("path_exceptions[%d].body_size_limit must be >= 0", i)
	}
	if exc.LoginProtection != nil && exc.LoginProtection.Enabled {
		if exc.LoginProtection.MaxAttempts <= 0 {
			return fmt.Errorf("path_exceptions[%d].login_protection.max_attempts must be > 0", i)
		}
		if exc.LoginProtection.WindowSec <= 0 {
			return fmt.Errorf("path_exceptions[%d].login_protection.window_sec must be > 0", i)
		}
	}
	return nil
}

// validatePathFieldRules checks the request field rules, the response decryption key and the
// response field rules of a path exception.
func validatePathFieldRules(i int, exc *PathExceptionConfig) error {
	for j, fr := range exc.FieldRules {
		if fr.Field == "" {
			return fmt.Errorf("path_exceptions[%d].field_rules[%d].field must not be empty", i, j)
		}
		if fr.Action != "mask" && fr.Action != "encrypt_aes" && fr.Action != "decrypt_aes" {
			return fmt.Errorf("path_exceptions[%d].field_rules[%d].action must be 'mask', 'encrypt_aes', or 'decrypt_aes'", i, j)
		}
		if fr.OnFailure != "" && (fr.Action != "encrypt_aes" || fr.OnFailure != "forward" && fr.OnFailure != "refuse") {
			return fmt.Errorf("path_exceptions[%d].field_rules[%d].on_failure must be 'forward' or 'refuse', with action 'encrypt_aes'", i, j)
		}
		if (fr.Action == "encrypt_aes" || fr.Action == "decrypt_aes") && len(fr.AESKey) != 64 {
			return fmt.Errorf("path_exceptions[%d].field_rules[%d].aes_key must be 64 hex chars (AES-256)", i, j)
		}
	}
	if exc.ResponseDecryptAES != "" && len(exc.ResponseDecryptAES) != 64 {
		return fmt.Errorf("path_exceptions[%d].response_decrypt_aes must be 64 hex chars (AES-256)", i)
	}
	for j, rfr := range exc.ResponseFieldRules {
		if rfr.Field == "" {
			return fmt.Errorf("path_exceptions[%d].response_field_rules[%d].field must not be empty", i, j)
		}
		if rfr.Action != "decrypt_aes" {
			return fmt.Errorf("path_exceptions[%d].response_field_rules[%d].action must be 'decrypt_aes'", i, j)
		}
		if len(rfr.AESKey) != 64 {
			return fmt.Errorf("path_exceptions[%d].response_field_rules[%d].aes_key must be 64 hex chars (AES-256)", i, j)
		}
	}
	return nil
}

func validateSemanticPolicies(policiesConfig *SemanticPoliciesConfig) error {
	const maxScore = 9999
	if policiesConfig != nil {
		policies := policiesConfig.thresholdPolicies()

		// LDAP and prototype pollution are score-scale, not threshold-scale:
		// their value lands on the same axis as thresholds.block (default 150),
		// so 0-100 is the wrong bound for them.
		for name, p := range map[string]*SemanticPolicyJSON{
			"ldap":            policiesConfig.LDAP,
			"proto_pollution": policiesConfig.ProtoPollution,
		} {
			if p == nil {
				continue
			}
			score := p.resolveBaseScore(0)
			if score < 0 || score > maxScore {
				return fmt.Errorf("semantic_policies.%s.base_score must be 0–%d", name, maxScore)
			}
		}
		// Threshold-scale engines with an independent decision-scale base
		// score: every one of them (SQL … Java have their own key).
		for name, p := range policies {
			if p == nil || p.BaseScore == nil {
				continue
			}
			if score := *p.BaseScore; score < 0 || score > maxScore {
				return fmt.Errorf("semantic_policies.%s.base_score must be 0–%d", name, maxScore)
			}
		}

		for name, p := range policies {
			if p == nil {
				continue
			}
			if p.BlockThreshold < 0 || p.BlockThreshold > 100 {
				return fmt.Errorf("semantic_policies.%s.block_threshold must be 0–100", name)
			}
			if p.SoftThreshold < 0 || p.SoftThreshold > 100 {
				return fmt.Errorf("semantic_policies.%s.soft_threshold must be 0–100", name)
			}
			if p.SoftThreshold > 0 && p.BlockThreshold > 0 && p.SoftThreshold > p.BlockThreshold {
				return fmt.Errorf("semantic_policies.%s.soft_threshold must not exceed block_threshold", name)
			}
		}
	}

	return nil
}

// validIPOrCIDR returns true if s is a valid IP address or CIDR (e.g. "1.2.3.4" or "10.0.0.0/8").
func validIPOrCIDR(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

func isAllowedBlockKeyField(s string) bool {
	allowed := map[string]bool{
		"remote_addr": true, "user_agent": true, "host": true, "request_id": true,
	}
	if allowed[s] {
		return true
	}
	// header:Header-Name (the header name is required)
	if strings.HasPrefix(s, "header:") && len(strings.TrimSpace(s[7:])) > 0 {
		return true
	}
	return false
}

func validateBodyLimitsFromRaw(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	for _, key := range []string{"request_body_limit", "response_body_limit", "request_body_in_memory_limit"} {
		v, ok := raw[key]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err == nil && s != "" {
			n := parseByteSize(s)
			if n == 0 {
				return fmt.Errorf("%s: invalid format (e.g. 1M, 512K, 128K)", key)
			}
			if n > 1024*1024*1024 {
				return fmt.Errorf("%s: max 1G", key)
			}
		}
	}
	return nil
}
