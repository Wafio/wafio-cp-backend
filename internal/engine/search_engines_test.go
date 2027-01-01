package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestAddSearchEngines(t *testing.T) {
	goodBots := func(rules []byte) (doc struct {
		BotProtection struct {
			Enabled  bool      `json:"enabled"`
			GoodBots []GoodBot `json:"good_bots"`
		} `json:"bot_protection"`
		Geo map[string]any `json:"geo"`
	}) {
		t.Helper()
		if err := json.Unmarshal(rules, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	// A new project misses none, and what is added is what it holds.
	fresh := goodBots(NewProjectRulesJSON()).BotProtection.GoodBots
	list, _ := json.Marshal(fresh)
	if missing := MissingSearchEngines(list); len(missing) != 0 {
		t.Errorf("a new project misses %v", missing)
	}
	out, added, err := AddSearchEngines([]byte(`{"geo":{"block_unknown_country":true}}`))
	if err != nil || !slices.Equal(added, searchEngines) {
		t.Fatalf("added %v: %v", added, err)
	}
	doc := goodBots(out)
	if a, b := fmt.Sprint(doc.BotProtection.GoodBots), fmt.Sprint(fresh); a != b || doc.BotProtection.Enabled || doc.Geo == nil {
		t.Errorf("document %s", out)
	}
	if err := ValidateRulesJSON(out); err != nil {
		t.Error(err)
	}
	// An entry with known counts whatever it skips; an id the customer took is not used twice.
	own := `{"id":"google","name":"my google","user_agent":"my-own-tool","skip":["score"]},{"id":"b","name":"b","known":"bing","skip":["rate_limits"]}`
	out, added, err = AddSearchEngines([]byte(`{"bot_protection":{"enabled":true,"good_bots":[` + own + `]}}`))
	if err != nil || !slices.Equal(added, []string{"google", "apple", "duckduckgo"}) {
		t.Fatalf("added %v: %v", added, err)
	}
	doc = goodBots(out)
	ids := []string{}
	for _, g := range doc.BotProtection.GoodBots {
		ids = append(ids, g.ID)
	}
	if !slices.Equal(ids, []string{"google", "b", "google-2", "apple", "duckduckgo"}) || !doc.BotProtection.Enabled {
		t.Errorf("ids %v", ids)
	}
	// The limit of the list.
	entries := make([]string, maxGoodBots-3)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"id":"e%d","name":"e","known":"yandex","skip":[]}`, i)
	}
	rules := func(n int) []byte {
		return []byte(`{"bot_protection":{"good_bots":[` + strings.Join(entries[:n], ",") + `]}}`)
	}
	if _, _, err := AddSearchEngines(rules(maxGoodBots - 3)); !errors.Is(err, ErrGoodBotsFull) {
		t.Errorf("97 entries: %v", err)
	}
	if _, added, err := AddSearchEngines(rules(maxGoodBots - 4)); err != nil || len(added) != 4 {
		t.Errorf("96 entries: %v %v", added, err)
	}
}
