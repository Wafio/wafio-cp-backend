package engine

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func allowlistOf(t *testing.T, rules json.RawMessage) []string {
	t.Helper()
	var doc struct {
		Challenge ChallengeConfig `json:"challenge"`
	}
	if err := json.Unmarshal(rules, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Challenge.GoodBotAllowlist
}

// The document of a new project, as an agent without bot_score gets it: the project and each kind of
// application override.
func TestWithCrawlerNames(t *testing.T) {
	entry := func(known string, skip ...string) map[string]any {
		return map[string]any{"id": known, "name": known, "known": known, "skip": skip}
	}
	rules := func(edit func(doc map[string]any)) json.RawMessage {
		var doc map[string]any
		if err := json.Unmarshal(NewProjectRulesJSON(), &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	goodBots := func(doc map[string]any, entries ...any) {
		doc["bot_protection"].(map[string]any)["good_bots"] = entries
	}
	apps := map[string]json.RawMessage{
		"own": rules(func(doc map[string]any) {
			goodBots(doc, entry("uptimerobot", "challenge"), entry("openai_training", "score"),
				map[string]any{"id": "mine", "name": "mine", "user_agent": "mybot", "skip": []string{"challenge"}})
			doc["challenge"].(map[string]any)["good_bot_allowlist"] = []string{"LinkedInBot"}
		}),
		"inherits": rules(func(doc map[string]any) {
			goodBots(doc, entry("stripe", "challenge"))
			delete(doc, "challenge")
		}),
		"default list": rules(func(doc map[string]any) {
			goodBots(doc, entry("apple", "challenge"), entry("anthropic", "challenge"))
			doc["challenge"].(map[string]any)["good_bot_allowlist"] = []string{}
		}),
		"nothing to add": rules(func(doc map[string]any) {
			goodBots(doc, entry("bing", "score"))
		}),
		"covered by the default list": rules(func(doc map[string]any) {
			goodBots(doc, entry("bing", "challenge"), entry("duckduckgo", "challenge"))
			delete(doc["challenge"].(map[string]any), "good_bot_allowlist")
		}),
	}
	list := []map[string]any{{"app_id": "none"}}
	for id, r := range apps {
		list = append(list, map[string]any{"app_id": id, "rules_json": r})
	}
	bundle, err := json.Marshal(map[string]any{"generation": 7, "rules_json": json.RawMessage(NewProjectRulesJSON()), "apps": list})
	if err != nil {
		t.Fatal(err)
	}

	var sent struct {
		Generation int64           `json:"generation"`
		Rules      json.RawMessage `json:"rules_json"`
		Apps       []struct {
			AppID string          `json:"app_id"`
			Rules json.RawMessage `json:"rules_json"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(WithCrawlerNames(bundle, false), &sent); err != nil {
		t.Fatal(err)
	}
	got := map[string]json.RawMessage{}
	for _, a := range sent.Apps {
		got[a.AppID] = a.Rules
	}
	engines := []string{"facebookexternalhit", "Twitterbot", "LinkedInBot", "Googlebot", "Google-InspectionTool", "AdsBot-Google",
		"Mediapartners-Google", "Storebot-Google", "GoogleOther", "bingbot", "BingPreview", "Applebot", "DuckDuckBot"}
	check := func(name string, rules json.RawMessage, want []string) {
		t.Helper()
		if have := allowlistOf(t, rules); !slices.Equal(have, want) {
			t.Errorf("%s: allowlist %v, want %v", name, have, want)
		}
	}
	check("project", sent.Rules, engines)
	check("own", got["own"], []string{"LinkedInBot", "UptimeRobot"})
	check("inherits", got["inherits"], []string{"facebookexternalhit", "Twitterbot", "LinkedInBot", "Stripe/1.0"})
	check("default list", got["default list"], append(slices.Clone(DefaultGoodBotAllowlist), "ClaudeBot", "Claude-User", "Claude-SearchBot"))
	if sent.Generation != 7 || got["none"] != nil {
		t.Errorf("generation %d, app without rules %s", sent.Generation, got["none"])
	}
	for _, name := range []string{"nothing to add", "covered by the default list"} {
		var before, after any
		_ = json.Unmarshal(apps[name], &before)
		_ = json.Unmarshal(got[name], &after)
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: the document changed", name)
		}
	}
	// Nothing else of a document changes.
	var stored, delivered map[string]any
	_ = json.Unmarshal(NewProjectRulesJSON(), &stored)
	_ = json.Unmarshal(sent.Rules, &delivered)
	delete(stored["challenge"].(map[string]any), "good_bot_allowlist")
	delete(delivered["challenge"].(map[string]any), "good_bot_allowlist")
	if !reflect.DeepEqual(stored, delivered) {
		t.Error("a key besides the allowlist changed")
	}

	plain := []byte(`{"generation":1,"rules_json":` + string(DefaultRulesJSON()) + `}`)
	if out := WithCrawlerNames(plain, false); string(out) != string(plain) {
		t.Error("a bundle without good bots was rewritten")
	}
}

// A disabled project challenge is not copied into an application.
func TestWithCrawlerNamesKeepsAnApplicationWithoutAChallenge(t *testing.T) {
	bundle := []byte(`{"rules_json":{"challenge":{"enabled":false}},"apps":[{"app_id":"a","rules_json":` +
		`{"bot_protection":{"good_bots":[{"id":"b","name":"b","known":"bing","skip":["challenge"]}]}}}]}`)
	if out := WithCrawlerNames(bundle, false); string(out) != string(bundle) {
		t.Errorf("rewritten: %s", out)
	}
}

// An agent that scores bots gets a program's name only while the bundle holds none of its addresses.
func TestWithCrawlerNamesForAnAgentThatScoresBots(t *testing.T) {
	bundle := func(ranges string) []byte {
		return []byte(`{"good_bot_ranges":` + ranges + `,"rules_json":` + string(NewProjectRulesJSON()) + `}`)
	}
	sent := func(b []byte) []string {
		var doc struct {
			Rules json.RawMessage `json:"rules_json"`
		}
		if err := json.Unmarshal(WithCrawlerNames(b, true), &doc); err != nil {
			t.Fatal(err)
		}
		return allowlistOf(t, doc.Rules)
	}
	stored := []string{"facebookexternalhit", "Twitterbot", "LinkedInBot"}
	google := []string{"Googlebot", "Google-InspectionTool", "AdsBot-Google", "Mediapartners-Google", "Storebot-Google", "GoogleOther"}
	want := slices.Concat(stored, google, []string{"DuckDuckBot"})
	if got := sent(bundle(`{"bing":["11.0.2.1/32"],"apple":["11.0.2.2/32"]}`)); !slices.Equal(got, want) {
		t.Errorf("without google and duckduckgo addresses: %v, want %v", got, want)
	}
	all := bundle(`{"google":["11.0.2.0/32"],"bing":["11.0.2.1/32"],"apple":["11.0.2.2/32"],"duckduckgo":["11.0.2.3/32"]}`)
	if out := WithCrawlerNames(all, true); string(out) != string(all) {
		t.Errorf("rewritten with every list held: %s", out)
	}
	if got := len(WithCrawlerNames(all, false)); got <= len(all) {
		t.Error("an agent without bot_score lost the names")
	}
}

func TestEveryReadyListHasCrawlerNames(t *testing.T) {
	for _, list := range GoodBotCatalog() {
		if len(crawlerNames[list.ID]) == 0 {
			t.Errorf("%s has no User-Agent name", list.ID)
		}
	}
}
