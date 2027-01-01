// The ready list of good bots: programs whose operators publish the addresses they send from. An entry
// of bot_protection.good_bots names one with "known".

package engine

import "slices"

// GoodBotList is one program of the ready list.
type GoodBotList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Page string `json:"page"` // the operator's page about its addresses
	// Lists are the published address lists; together they are the program's addresses.
	Lists []string `json:"lists"`
}

var goodBotCatalog = []GoodBotList{
	{ID: "google", Name: "Google Search and other Google crawlers",
		Page: "https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests",
		Lists: []string{
			"https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
			"https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
		}},
	{ID: "bing", Name: "Bing",
		Page:  "https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot",
		Lists: []string{"https://www.bing.com/toolbox/bingbot.json"}},
	{ID: "apple", Name: "Apple",
		Page:  "https://support.apple.com/en-us/119829",
		Lists: []string{"https://search.developer.apple.com/applebot.json"}},
	{ID: "duckduckgo", Name: "DuckDuckGo",
		Page:  "https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot",
		Lists: []string{"https://duckduckgo.com/duckduckbot.json"}},
	{ID: "openai_search", Name: "OpenAI search",
		Page:  "https://developers.openai.com/api/docs/bots",
		Lists: []string{"https://openai.com/searchbot.json"}},
	{ID: "openai_training", Name: "OpenAI training",
		Page:  "https://developers.openai.com/api/docs/bots",
		Lists: []string{"https://openai.com/gptbot.json"}},
	{ID: "openai_user", Name: "OpenAI user requests",
		Page:  "https://developers.openai.com/api/docs/bots",
		Lists: []string{"https://openai.com/chatgpt-user.json"}},
	{ID: "anthropic", Name: "Anthropic",
		Page:  "https://support.claude.com/en/articles/8896518",
		Lists: []string{"https://claude.com/crawling/bots.json"}},
	{ID: "perplexity", Name: "Perplexity search",
		Page:  "https://docs.perplexity.ai/guides/bots",
		Lists: []string{"https://www.perplexity.ai/perplexitybot.json"}},
	{ID: "perplexity_user", Name: "Perplexity user requests",
		Page:  "https://docs.perplexity.ai/guides/bots",
		Lists: []string{"https://www.perplexity.ai/perplexity-user.json"}},
	{ID: "commoncrawl", Name: "Common Crawl",
		Page:  "https://commoncrawl.org/ccbot",
		Lists: []string{"https://index.commoncrawl.org/ccbot.json"}},
	{ID: "ahrefs", Name: "Ahrefs",
		Page:  "https://ahrefs.com/robot",
		Lists: []string{"https://api.ahrefs.com/v3/public/crawler-ip-ranges"}},
	{ID: "uptimerobot", Name: "UptimeRobot",
		Page:  "https://uptimerobot.com/help/locations",
		Lists: []string{"https://api.uptimerobot.com/meta/ips"}},
	{ID: "pingdom", Name: "Pingdom",
		Page:  "https://documentation.solarwinds.com",
		Lists: []string{"https://my.pingdom.com/probes/ipv4", "https://my.pingdom.com/probes/ipv6"}},
	{ID: "betterstack", Name: "Better Stack",
		Page:  "https://betterstack.com/docs/uptime/frequently-asked-questions",
		Lists: []string{"https://incidents.betterstack.com/ips.txt"}},
	{ID: "statuscake", Name: "StatusCake",
		Page:  "https://www.statuscake.com/kb/knowledge-base/what-are-your-ips",
		Lists: []string{"https://app.statuscake.com/Workfloor/Locations.php?format=json"}},
	{ID: "stripe", Name: "Stripe webhooks",
		Page:  "https://docs.stripe.com/ips",
		Lists: []string{"https://stripe.com/files/ips/ips_webhooks.json"}},
}

// GoodBotCatalog is the ready list. The slices inside its entries are shared: do not change them.
func GoodBotCatalog() []GoodBotList { return slices.Clone(goodBotCatalog) }

// GoodBotListByID returns the entry of the ready list with that id.
func GoodBotListByID(id string) (GoodBotList, bool) {
	i := slices.IndexFunc(goodBotCatalog, func(l GoodBotList) bool { return l.ID == id })
	if i < 0 {
		return GoodBotList{}, false
	}
	return goodBotCatalog[i], true
}
