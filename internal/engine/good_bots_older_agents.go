// A WAF agent reads challenge.good_bot_allowlist. The bundle sent to it names a ready good bot there when
// the agent cannot tell the program by its addresses: an agent without FeatureBotScore ignores
// bot_protection.good_bots altogether, and another has nothing to match while a list was never fetched.
// The stored policy does not change.

package engine

import (
	"encoding/json"
	"slices"
	"strings"
)

// crawlerNames are the texts the User-Agent of each GoodBotCatalog program holds.
var crawlerNames = map[string][]string{
	"google":          {"Googlebot", "Google-InspectionTool", "AdsBot-Google", "Mediapartners-Google", "Storebot-Google", "GoogleOther"},
	"bing":            {"bingbot", "BingPreview"},
	"apple":           {"Applebot"},
	"duckduckgo":      {"DuckDuckBot"},
	"openai_search":   {"OAI-SearchBot"},
	"openai_training": {"GPTBot"},
	"openai_user":     {"ChatGPT-User"},
	"anthropic":       {"ClaudeBot", "Claude-User", "Claude-SearchBot"},
	"perplexity":      {"PerplexityBot"},
	"perplexity_user": {"Perplexity-User"},
	"commoncrawl":     {"CCBot"},
	"ahrefs":          {"AhrefsBot", "AhrefsSiteAudit"},
	"uptimerobot":     {"UptimeRobot"},
	"pingdom":         {"Pingdom.com_bot"},
	"betterstack":     {"Better Uptime Bot"},
	"statuscake":      {"StatusCake"},
	"stripe":          {"Stripe/1.0"},
}

// WithCrawlerNames returns the bundle in which every policy whose ready entries skip the challenge names
// their crawlers in challenge.good_bot_allowlist. For an agent that scores bots (scoresBots) that is only
// the programs whose addresses the bundle does not hold. The input is returned when there is nothing to add.
func WithCrawlerNames(bundle []byte, scoresBots bool) []byte {
	var held struct {
		Ranges map[string]json.RawMessage `json:"good_bot_ranges"`
	}
	if scoresBots {
		_ = json.Unmarshal(bundle, &held) // a value of the wrong type leaves every program named
	}
	out, _ := editObject(bundle, func(top map[string]json.RawMessage) bool {
		changed := false
		var fallback json.RawMessage
		for _, k := range foldKeys(top, "rules_json") {
			fallback = enabledChallenge(top[k])
			if v, ok := nameCrawlers(top[k], nil, held.Ranges); ok {
				top[k], changed = v, true
			}
		}
		for _, k := range foldKeys(top, "apps") {
			if v, ok := editArray(top[k], func(el json.RawMessage) (json.RawMessage, bool) {
				return editObject(el, func(app map[string]json.RawMessage) bool {
					named := false
					for _, rk := range foldKeys(app, "rules_json") {
						if v, ok := nameCrawlers(app[rk], fallback, held.Ranges); ok {
							app[rk], named = v, true
						}
					}
					return named
				})
			}); ok {
				top[k], changed = v, true
			}
		}
		return changed
	})
	return out
}

// enabledChallenge returns the challenge block of rules when it is on. An agent uses the project's block
// for an application whose own rules have none.
func enabledChallenge(rules json.RawMessage) json.RawMessage {
	var doc struct {
		Challenge json.RawMessage `json:"challenge"`
	}
	var challenge struct {
		Enabled bool `json:"enabled"`
	}
	if json.Unmarshal(rules, &doc) != nil || json.Unmarshal(doc.Challenge, &challenge) != nil || !challenge.Enabled {
		return nil
	}
	return doc.Challenge
}

// nameCrawlers adds the crawlers of the ready entries of rules to its challenge allowlist, those of a
// list in held left out. fallback is the challenge block the agent uses when rules has none.
func nameCrawlers(rules, fallback json.RawMessage, held map[string]json.RawMessage) (json.RawMessage, bool) {
	var doc struct {
		BotProtection struct {
			GoodBots []GoodBot `json:"good_bots"`
		} `json:"bot_protection"`
	}
	_ = json.Unmarshal(rules, &doc) // a value of the wrong type leaves the rest decoded
	var names []string
	for _, g := range doc.BotProtection.GoodBots {
		if _, ok := held[g.Known]; !ok && slices.Contains(g.Skip, GoodBotSkipChallenge) {
			names = append(names, crawlerNames[g.Known]...)
		}
	}
	if len(names) == 0 {
		return rules, false
	}
	return editObject(rules, func(top map[string]json.RawMessage) bool {
		keys := foldKeys(top, "challenge")
		if len(keys) == 0 && fallback != nil {
			top["challenge"], keys = fallback, []string{"challenge"}
		}
		changed := false
		for _, k := range keys {
			if v, ok := allowNames(top[k], names); ok {
				top[k], changed = v, true
			}
		}
		return changed
	})
}

// allowNames adds names to good_bot_allowlist of a challenge block.
func allowNames(challenge json.RawMessage, names []string) (json.RawMessage, bool) {
	return editObject(challenge, func(block map[string]json.RawMessage) bool {
		keys := foldKeys(block, "good_bot_allowlist")
		var list []string
		for _, k := range keys {
			if json.Unmarshal(block[k], &list) != nil {
				return false
			}
		}
		// The agent reads an empty list as its own default list, so names are added to that.
		if len(list) == 0 {
			list = slices.Clone(DefaultGoodBotAllowlist)
		}
		stored := len(list)
		for _, name := range names {
			if !slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, name) }) {
				list = append(list, name)
			}
		}
		if len(list) == stored {
			return false
		}
		out, err := json.Marshal(list)
		if err != nil {
			return false
		}
		for _, k := range keys {
			delete(block, k)
		}
		block["good_bot_allowlist"] = out
		return true
	})
}
