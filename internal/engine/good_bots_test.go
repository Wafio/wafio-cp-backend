package engine

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const goodBotHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func goodBotsDoc(entries string) []byte {
	return []byte(`{"bot_protection":{"good_bots":` + entries + `}}`)
}

func TestGoodBotsSaveAccepts(t *testing.T) {
	for _, list := range []string{
		`[]`,
		`null`,
		`[{"id":"google","name":"Google","known":"google","skip":["score","challenge","rate_limits"]}]`,
		`[{"id":"seo","name":"SEO tool","user_agent":"SemrushBot","skip":["score"],"skip_page_limits":true}]`,
		`[{"id":"office","name":"Office","cidrs":["203.0.113.7","2001:db8::/32"],"skip":["rate_limits"]}]`,
		`[{"id":"partner","name":"Partner","user_agent":"abc","header":{"name":"X-Bot-Token","sha256":"` + goodBotHash + `"},"skip":["challenge"]}]`,
		`[{"id":"wide","name":"Wide","cidrs":["10.0.0.0/8","2600::/16","::ffff:11.0.0.0/104","::ffff:203.0.113.7"],"skip":["score"]}]`,
		`[{"id":"proof","name":"Proof","user_agent":"Mozilla","cidrs":["203.0.113.7"],"skip":["score"]}]`,
	} {
		if err := ValidateRulesJSONForSave(goodBotsDoc(list)); err != nil {
			t.Errorf("%s: %v", list, err)
		}
	}
}

func TestGoodBotsSaveNamesTheWrongKey(t *testing.T) {
	entry := func(rest string) string { return `[{"id":"a","name":"A",` + rest + `}]` }
	ua := func(rest string) string { return entry(`"user_agent":"tool",` + rest) }
	header := func(name, sum string) string {
		return entry(`"header":{"name":"` + name + `","sha256":"` + sum + `"},"skip":["score"]`)
	}
	many := func(n int) string {
		var list []string
		for i := range n {
			list = append(list, `{"id":"i`+strconv.Itoa(i)+`","name":"A","user_agent":"tool","skip":["score"]}`)
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	if err := ValidateRulesJSONForSave(goodBotsDoc(many(maxGoodBots))); err != nil {
		t.Fatalf("%d entries: %v", maxGoodBots, err)
	}
	for _, c := range []struct{ list, want string }{
		{`{}`, "good_bots must be a list"},
		{many(maxGoodBots + 1), "max 100 entries"},
		{`[null]`, "good_bots[0] must be an object"},
		{ua(`"skip":["score"],"skpi":1`), "good_bots[0].skpi is not a known key"},
		{header("X-Bot-Token", goodBotHash+`","value":"x`), "good_bots[0].header.value is not a known key"},
		{ua(`"skip":"score"`), "good_bots[0].skip has the wrong type"},
		{`[{"name":"A","user_agent":"tool","skip":["score"]}]`, "good_bots[0].id"},
		{`[{"id":"a","name":" ","user_agent":"tool","skip":["score"]}]`, "good_bots[0].name"},
		{`[{"id":"a","name":"` + strings.Repeat("n", 101) + `","user_agent":"tool","skip":["score"]}]`, "good_bots[0].name"},
		{`[{"id":"a","name":"A","user_agent":"tool","skip":["score"]},{"id":"a","name":"B","user_agent":"tool","skip":["score"]}]`, `good_bots[1].id "a" is used twice`},
		{entry(`"skip":["score"]`), "needs known, user_agent, cidrs or header"},
		{entry(`"known":"yandex","skip":["score"]`), "good_bots[0].known"},
		{entry(`"known":"google","cidrs":["203.0.113.7"],"skip":["score"]`), "good_bots[0].known takes no"},
		{entry(`"user_agent":"ab","skip":["score"]`), "good_bots[0].user_agent must be 3 to 200"},
		{entry(`"user_agent":" tool","skip":["score"]`), "good_bots[0].user_agent must not begin or end with a space"},
		{entry(`"user_agent":"tool ","skip":["score"]`), "good_bots[0].user_agent must not begin or end with a space"},
		{entry(`"user_agent":"to\u0001ol","skip":["score"]`), "good_bots[0].user_agent must be"},
		{`[{"id":"a","name":"A\u0007","user_agent":"tool","skip":["score"]}]`, "good_bots[0].name"},
		{`[{"id":"a","name":"A\nB","user_agent":"tool","skip":["score"]}]`, "good_bots[0].name"},
		{entry(`"user_agent":"` + strings.Repeat("u", 201) + `","skip":["score"]`), "good_bots[0].user_agent"},
		{entry(`"user_agent":"Mozilla","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"chrome/","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Safari","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Edg/","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Firefox","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Windows NT","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"iPhone","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"android","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Gecko","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"CriOS","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"Mobile","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"(KHTML, like Gecko)","skip":["score"]`), "ordinary browsers"},
		{entry(`"user_agent":"mozilla","skip":["score"],"skip_page_limits":true`), "ordinary browsers"},
		{entry(`"user_agent":"Safari","skip":["challenge"]`), "ordinary browsers"},
		{entry(`"cidrs":["203.0.113.7","0.0.0.0/0"],"skip":["score"]`), "good_bots[0].cidrs[1]"},
		{entry(`"cidrs":["10.0.0.0/7"],"skip":["score"]`), "/8 or narrower (IPv4)"},
		{entry(`"cidrs":["2001::/15"],"skip":["score"]`), "/16 or narrower (IPv6)"},
		{entry(`"cidrs":["::ffff:0.0.0.0/96"],"skip":["score"]`), "good_bots[0].cidrs[0]"},
		{entry(`"cidrs":["::ffff:10.0.0.0/103"],"skip":["score"]`), "good_bots[0].cidrs[0]"},
		{entry(`"cidrs":["::/0"],"skip":["score"]`), "good_bots[0].cidrs[0]"},
		{entry(`"cidrs":[""],"skip":["score"]`), "good_bots[0].cidrs[0]"},
		{entry(`"cidrs":[` + strings.Repeat(`"203.0.113.7",`, 100) + `"203.0.113.7"],"skip":["score"]`), "good_bots[0].cidrs: max 100"},
		{header("X-Monitor", goodBotHash), "good_bots[0].header.name"},
		{header("X Bot Token", goodBotHash), "good_bots[0].header.name"},
		{header("X-Bot-Token", "secret-value-in-clear"), "good_bots[0].header.sha256"},
		{header("X-Bot-Token", strings.ToUpper(goodBotHash)), "good_bots[0].header.sha256"},
		{ua(`"skip":[]`), "good_bots[0].skip must name"},
		{ua(`"skip":["score","volume"]`), `got "volume"`},
		{ua(`"skip":["rate_limits"]`), "anybody can send a name"},
		{ua(`"skip":["challenge"],"skip_page_limits":true`), `skip_page_limits needs "score"`},
		{entry(`"known":"bing","skip":["score"],"skip_page_limits":true`), "good_bots[0].skip_page_limits"},
	} {
		err := ValidateRulesJSONForSave(goodBotsDoc(c.list))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%.120s: got %v, want %q", c.list, err, c.want)
		}
	}
}

func TestPageStatusAndAddressLimitSaveChecks(t *testing.T) {
	for doc, want := range map[string]string{
		`{"challenge":{"page_status":200}}`:                 "",
		`{"challenge":{"page_status":403}}`:                 "",
		`{"challenge":{"page_status":null}}`:                "",
		`{"challenge":{"page_status":302}}`:                 "challenge.page_status",
		`{"challenge":{"page_status":"403"}}`:               "challenge.page_status",
		`{"l7_flood":{"max_requests_per_address":0}}`:       "",
		`{"l7_flood":{"max_requests_per_address":1000000}}`: "",
		`{"l7_flood":{"max_requests_per_address":-1}}`:      "l7_flood.max_requests_per_address",
		`{"l7_flood":{"max_requests_per_address":1000001}}`: "l7_flood.max_requests_per_address",
		`{"l7_flood":{"max_requests_per_address":1.5}}`:     "l7_flood.max_requests_per_address",
		`{"l7_flood":{"Max_Requests_Per_Address":"10000"}}`: "l7_flood.max_requests_per_address",
		`{"Challenge":{"Page_Status":500}}`:                 "challenge.page_status",
		`{"bot_protection":{"Good_Bots":[{"id":"a"}]}}`:     "good_bots[0]",
		`{"l7_flood":{"enabled":false},"challenge":{}}`:     "",
	} {
		err := ValidateRulesJSONForSave([]byte(doc))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q", doc, err, want)
		}
	}
	for stored, want := range map[int]int{0: 200, 200: 200, 302: 200, 403: 403} {
		c := ChallengeConfig{PageStatus: stored}
		applyChallengeDefaults(&c)
		if c.PageStatus != want {
			t.Errorf("page_status %d reads as %d, want %d", stored, c.PageStatus, want)
		}
	}
}

func TestNewProjectRules(t *testing.T) {
	if err := ValidateRulesJSONForSave(NewProjectRulesJSON()); err != nil {
		t.Fatal(err)
	}
	var fresh, base map[string]map[string]any
	read := func(raw []byte, into *map[string]map[string]any) {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		*into = map[string]map[string]any{}
		for k, v := range doc {
			section, ok := v.(map[string]any)
			if !ok {
				section = map[string]any{"value": v}
			}
			(*into)[k] = section
		}
	}
	read(NewProjectRulesJSON(), &fresh)
	read(DefaultRulesJSON(), &base)

	challenge := fresh["challenge"]
	if challenge["enabled"] != true || challenge["trigger"] != "on_bot_detect" || challenge["page_status"] != float64(403) || challenge["follow_mode"] != true ||
		!reflect.DeepEqual(challenge["good_bot_allowlist"], []any{"facebookexternalhit", "Twitterbot", "LinkedInBot"}) {
		t.Errorf("challenge: %v", challenge)
	}
	if fresh["l7_flood"]["max_requests_per_address"] != float64(10000) || fresh["l7_flood"]["max_requests"] != float64(500) {
		t.Errorf("l7_flood: %v", fresh["l7_flood"])
	}
	list, _ := json.Marshal(fresh["bot_protection"]["good_bots"])
	var bots []GoodBot
	if err := json.Unmarshal(list, &bots); err != nil {
		t.Fatal(err)
	}
	var defaults []string
	for _, b := range bots {
		defaults = append(defaults, b.Known+": "+b.Name)
		if !reflect.DeepEqual(b.Skip, []string{GoodBotSkipScore, GoodBotSkipChallenge}) {
			t.Errorf("%s skips %v", b.ID, b.Skip)
		}
	}
	if !reflect.DeepEqual(defaults, []string{"google: Google Search and other Google crawlers", "bing: Bing", "apple: Apple", "duckduckgo: DuckDuckGo"}) {
		t.Errorf("good bots: %v", defaults)
	}

	// Nothing else differs from the document of a stored project.
	for _, doc := range []map[string]map[string]any{fresh, base} {
		for _, k := range []string{"enabled", "trigger", "page_status", "good_bot_allowlist", "template_version", "follow_mode"} {
			delete(doc["challenge"], k)
		}
		for _, k := range []string{"good_bots", "header_checks", "client_hints_check", "browser_impersonation_check"} {
			delete(doc["bot_protection"], k)
		}
		delete(doc["l7_flood"], "max_requests_per_address")
		delete(doc["l7_flood"], "ipv6_network")
		delete(doc["block_policy"], "ipv6_network")
		delete(doc["block_policy"], "count_window_sec")
		delete(doc["semantic_policies"], "on_decompress_limit")
	}
	if !reflect.DeepEqual(fresh, base) {
		t.Errorf("new project rules differ elsewhere:\n%v\n%v", fresh, base)
	}
}

func TestSaveKeepsBotSettings(t *testing.T) {
	stored := `{"geo":{},"bot_protection":{"good_bots":[{"id":"a"}]},"challenge":{"page_status":403},"l7_flood":{"max_requests_per_address":10000}}`
	for _, c := range []struct{ name, doc, stored, want string }{
		{"not named", `{"geo":{},"bot_protection":{},"challenge":{},"l7_flood":{}}`, stored, stored},
		{"null", `{"geo":{},"bot_protection":{"good_bots":null},"challenge":{"page_status":null},"l7_flood":{"max_requests_per_address":null}}`, stored, stored},
		{"replaced", `{"geo":{},"bot_protection":{"good_bots":[]},"challenge":{"page_status":200},"l7_flood":{"max_requests_per_address":0}}`, stored,
			`{"geo":{},"bot_protection":{"good_bots":[]},"challenge":{"page_status":200},"l7_flood":{"max_requests_per_address":0}}`},
		{"only the bot section is added", `{"geo":{}}`, stored, `{"geo":{},"bot_protection":{"good_bots":[{"id":"a"}]}}`},
		{"a section that is null", `{"geo":{},"bot_protection":null}`, stored, `{"geo":{},"bot_protection":{"good_bots":[{"id":"a"}]}}`},
		{"stored without them", `{"geo":{},"bot_protection":{},"challenge":{},"l7_flood":{}}`, `{}`, `{"geo":{},"bot_protection":{},"challenge":{},"l7_flood":{}}`},
		{"nothing stored", `{"bot_protection":{},"challenge":{},"l7_flood":{}}`, "",
			`{"geo":{"block_unknown_country":true},"bot_protection":{},"challenge":{},"l7_flood":{}}`},
	} {
		got, err := KeepCountryChoice([]byte(c.doc), func() ([]byte, error) {
			if c.stored == "" {
				return nil, nil
			}
			return []byte(c.stored), nil
		})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(c.want), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// The added section holds the list alone, which leaves bot protection off as no section does.
func TestKeptGoodBotsSectionIsOff(t *testing.T) {
	got, err := KeepCountryChoice([]byte(`{"geo":{}}`), func() ([]byte, error) { return NewProjectRulesJSON(), nil })
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]any
	if err := json.Unmarshal(got, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc["bot_protection"]) != 1 || doc["bot_protection"]["good_bots"] == nil {
		t.Fatalf("bot_protection: %v", doc["bot_protection"])
	}
	res, err := parseRuleMapJSON(got)
	if err != nil {
		t.Fatal(err)
	}
	if res.BotProtection == nil || res.BotProtection.Enabled {
		t.Errorf("parsed: %+v", res.BotProtection)
	}
}

// The ready list is part of the contract: an id is stored in policies, and a list address decides who passes.
func TestGoodBotCatalog(t *testing.T) {
	const openai, perplexity = "https://openai.com/", "https://www.perplexity.ai/"
	want := []GoodBotList{
		{ID: "google", Name: "Google Search and other Google crawlers", Lists: []string{
			"https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
			"https://developers.google.com/static/crawling/ipranges/special-crawlers.json"}},
		{ID: "bing", Name: "Bing", Lists: []string{"https://www.bing.com/toolbox/bingbot.json"}},
		{ID: "apple", Name: "Apple", Lists: []string{"https://search.developer.apple.com/applebot.json"}},
		{ID: "duckduckgo", Name: "DuckDuckGo", Lists: []string{"https://duckduckgo.com/duckduckbot.json"}},
		{ID: "openai_search", Name: "OpenAI search", Lists: []string{openai + "searchbot.json"}},
		{ID: "openai_training", Name: "OpenAI training", Lists: []string{openai + "gptbot.json"}},
		{ID: "openai_user", Name: "OpenAI user requests", Lists: []string{openai + "chatgpt-user.json"}},
		{ID: "anthropic", Name: "Anthropic", Lists: []string{"https://claude.com/crawling/bots.json"}},
		{ID: "perplexity", Name: "Perplexity search", Lists: []string{perplexity + "perplexitybot.json"}},
		{ID: "perplexity_user", Name: "Perplexity user requests", Lists: []string{perplexity + "perplexity-user.json"}},
		{ID: "commoncrawl", Name: "Common Crawl", Lists: []string{"https://index.commoncrawl.org/ccbot.json"}},
		{ID: "ahrefs", Name: "Ahrefs", Lists: []string{"https://api.ahrefs.com/v3/public/crawler-ip-ranges"}},
		{ID: "uptimerobot", Name: "UptimeRobot", Lists: []string{"https://api.uptimerobot.com/meta/ips"}},
		{ID: "pingdom", Name: "Pingdom", Lists: []string{"https://my.pingdom.com/probes/ipv4", "https://my.pingdom.com/probes/ipv6"}},
		{ID: "betterstack", Name: "Better Stack", Lists: []string{"https://incidents.betterstack.com/ips.txt"}},
		{ID: "statuscake", Name: "StatusCake", Lists: []string{"https://app.statuscake.com/Workfloor/Locations.php?format=json"}},
		{ID: "stripe", Name: "Stripe webhooks", Lists: []string{"https://stripe.com/files/ips/ips_webhooks.json"}},
	}
	got := GoodBotCatalog()
	for i, l := range got {
		if !goodBotID.MatchString(l.ID) || !strings.HasPrefix(l.Page, "https://") {
			t.Errorf("entry %q: page %q", l.ID, l.Page)
		}
		got[i].Page = ""
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ready list:\n%v\nwant\n%v", got, want)
	}
}
