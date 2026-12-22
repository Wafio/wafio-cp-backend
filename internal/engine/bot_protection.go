// Package engine: the "bot_protection" block of rules_json.
package engine

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
)

// BotProtectionConfig is the "bot_protection" block in rules_json (optional).
// Mode: off = disabled; log = record only; block = block when score > 0; score = add to WAF total score.
type BotProtectionConfig struct {
	Enabled                   bool     `json:"enabled"`
	Mode                      string   `json:"mode"`                        // "off" | "log" | "block" | "score"
	BaseScore                 int      `json:"base_score"`                  // score when bot detected (e.g. 100); used for block/threshold
	EmptyUABlock              bool     `json:"empty_ua_block"`              // treat empty or "-" User-Agent as bot
	UABlocklist               []string `json:"ua_blocklist"`                // substring/regex patterns; match = bot
	UAAllowlist               []string `json:"ua_allowlist"`                // if UA matches allowlist, skip bot score (e.g. Googlebot)
	JA4Blocklist              []string `json:"ja4_blocklist"`               // JA4 fingerprints (e.g. t13d1516h2_...); match = bot
	JA4Allowlist              []string `json:"ja4_allowlist"`               // JA4 fingerprints to never block
	JA3Blocklist              []string `json:"ja3_blocklist,omitempty"`     // legacy JA3 hashes (md5); match = bot
	JA3Allowlist              []string `json:"ja3_allowlist,omitempty"`     // legacy JA3 hashes to never block
	HeaderChecks              bool     `json:"header_checks"`               // if true, score when Accept/Accept-Language missing (browser-like check)
	ClientHintsCheck          bool     `json:"client_hints_check"`          // verify Sec-CH-UA consistency and HeadlessChrome
	BrowserImpersonationCheck bool     `json:"browser_impersonation_check"` // detect tools impersonating browser UA without browser headers
	BlockAICrawlers           bool     `json:"block_ai_crawlers"`           // block AI scrapers (GPTBot, ClaudeBot, Bytespider, etc.)
	uaBlockRegex              *regexp.Regexp
	uaAllowRegex              *regexp.Regexp
	aiCrawlerRegex            *regexp.Regexp
	ja4BlockSet               map[string]struct{}
	ja4AllowSet               map[string]struct{}
	ja3BlockSet               map[string]struct{}
	ja3AllowSet               map[string]struct{}
}

// PrepareBotProtection compiles regexes and builds sets from config. Call once after loading config.
func PrepareBotProtection(cfg *BotProtectionConfig) {
	if cfg == nil {
		return
	}
	cfg.uaBlockRegex = buildCombinedRegex(cfg.UABlocklist)
	cfg.uaAllowRegex = buildCombinedRegex(cfg.UAAllowlist)
	cfg.ja4BlockSet = sliceToSet(normalizeFingerprintList(cfg.JA4Blocklist))
	cfg.ja4AllowSet = sliceToSet(normalizeFingerprintList(cfg.JA4Allowlist))
	cfg.ja3BlockSet = sliceToSet(normalizeFingerprintList(cfg.JA3Blocklist))
	cfg.ja3AllowSet = sliceToSet(normalizeFingerprintList(cfg.JA3Allowlist))
	if cfg.BlockAICrawlers {
		cfg.aiCrawlerRegex = regexp.MustCompile(`(?i)(?:gptbot|chatgpt-user|claudebot|anthropic-ai|bytespider|ccbot|perplexitybot|diffbot|facebookbot|amazonbot|omgilibot|youbot|applebot-extended)`)
	}
}

// Limits a save puts on each User-Agent list, far above the built-in blocklist of about 700 short
// entries, which compiles to under 10,000 instructions.
const (
	maxUAPatterns    = 2000
	maxUAPatternLen  = 1024
	maxUAListProgram = 1 << 17
)

// uaPattern returns a list entry as regex source: one without metacharacters is a literal substring.
func uaPattern(p string) string {
	p = strings.TrimSpace(p)
	if !strings.ContainsAny(p, ".*+?[]()|^$\\") {
		p = regexp.QuoteMeta(p)
	}
	return p
}

// combinedUASource is the single case-insensitive alternation of all patterns, "" if there are none.
func combinedUASource(patterns []string) string {
	parts := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = uaPattern(p); p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "(?i)(?:" + strings.Join(parts, "|") + ")"
}

// checkUAList bounds one list before it is compiled. A combined list is measured as one regex,
// because entries that are no regex on their own can join into one.
func checkUAList(name string, list []string, combined bool) error {
	if len(list) > maxUAPatterns {
		return fmt.Errorf("%s: max %d patterns allowed (got %d)", name, maxUAPatterns, len(list))
	}
	var sources []string
	for i, p := range list {
		if len(p) > maxUAPatternLen {
			return fmt.Errorf("%s[%d] too long (max %d chars)", name, i, maxUAPatternLen)
		}
		if p = uaPattern(p); p != "" && !combined {
			sources = append(sources, "(?i)"+p)
		}
	}
	if combined {
		sources = []string{combinedUASource(list)}
	}
	total := 0
	for _, src := range sources {
		parsed, err := syntax.Parse(src, syntax.Perl)
		if err != nil {
			continue // the loader cannot compile it either
		}
		_, floor := boundedSimplify(parsed, maxUAListProgram)
		if total += floor; total > maxUAListProgram {
			return fmt.Errorf("%s: %w (max %d instructions for the list)", name, ErrRuleRegexTooComplex, maxUAListProgram)
		}
	}
	return nil
}

// buildCombinedRegex compiles all patterns into one regex, nil if there is none or one is invalid.
func buildCombinedRegex(patterns []string) *regexp.Regexp {
	source := combinedUASource(patterns)
	if source == "" {
		return nil
	}
	re, err := regexp.Compile(source)
	if err != nil {
		return nil
	}
	return re
}

func sliceToSet(ss []string) map[string]struct{} {
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}

func normalizeFingerprintList(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
