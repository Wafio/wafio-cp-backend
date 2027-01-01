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
	// GoodBots are read by the bot score, whatever Enabled and Mode say about the checks above.
	GoodBots []GoodBot `json:"good_bots,omitempty"`
}

// Limits a save puts on each User-Agent list, far above the built-in blocklist of about 700 short
// entries.
const (
	maxUAPatterns   = 2000
	maxUAPatternLen = 1024
)

// uaPattern returns a list entry as regex source: one without metacharacters is a literal substring.
func uaPattern(p string) string {
	p = strings.TrimSpace(p)
	if !strings.ContainsAny(p, ".*+?[]()|^$\\") {
		p = regexp.QuoteMeta(p)
	}
	return p
}

// checkUAList bounds one list. With cost, the agent joins the entries into one regex and drops the
// whole list when that fails, so each entry has to parse on its own; cost adds up their class cost.
// A stored entry passes unchecked.
func checkUAList(name string, list []string, cost *int, stored *StoredValues) error {
	if stored.tooLong(name, len(list), maxUAPatterns) {
		return fmt.Errorf("%s: max %d patterns allowed (got %d)", name, maxUAPatterns, len(list))
	}
	for i, p := range list {
		if stored.holds(name, strings.TrimSpace(p)) {
			continue
		}
		if len(p) > maxUAPatternLen {
			return fmt.Errorf("%s[%d] too long (max %d bytes)", name, i, maxUAPatternLen)
		}
		if p = uaPattern(p); p == "" || cost == nil {
			continue
		}
		*cost += classCost(p)
		if err := checkClassCost(*cost); err != nil {
			return fmt.Errorf("%s[%d]: %w", name, i, err)
		}
		if _, err := syntax.Parse("(?i)"+p, syntax.Perl); err != nil {
			return fmt.Errorf("%s[%d] invalid regex: %w", name, i, shortRegexError(err))
		}
	}
	return nil
}
