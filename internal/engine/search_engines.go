// The search engines of the ready list, as good bots of a policy.

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

var searchEngines = []string{"google", "bing", "apple", "duckduckgo"}

// ErrGoodBotsFull: bot_protection.good_bots has no room for the entries to add.
var ErrGoodBotsFull = fmt.Errorf("bot_protection.good_bots holds %d entries at most", maxGoodBots)

// searchEngineGoodBot is the entry of a new project for one of searchEngines.
func searchEngineGoodBot(id string) GoodBot {
	list, _ := GoodBotListByID(id)
	return GoodBot{ID: id, Name: list.Name, Known: id, Skip: []string{GoodBotSkipScore, GoodBotSkipChallenge}}
}

// MissingSearchEngines returns the search engines that goodBots, a bot_protection.good_bots value, has no
// known entry for.
func MissingSearchEngines(goodBots []byte) []string {
	var entries []GoodBot
	_ = json.Unmarshal(goodBots, &entries) // what is no list names none
	missing := []string{}
	for _, id := range searchEngines {
		if !slices.ContainsFunc(entries, func(g GoodBot) bool { return g.Known == id }) {
			missing = append(missing, id)
		}
	}
	return missing
}

// AddSearchEngines adds the MissingSearchEngines of a rules_json to it, as a new project holds them, and
// returns the document and what was added. The other entries stay as they are.
func AddSearchEngines(rules []byte) ([]byte, []string, error) {
	var top map[string]json.RawMessage
	if json.Unmarshal(rules, &top) != nil || top == nil {
		return nil, nil, errors.New("rules_json is not an object")
	}
	_, list, ok := settingAt(top, "bot_protection", "good_bots")
	var entries []json.RawMessage
	if !ok || list != nil && json.Unmarshal(list, &entries) != nil {
		return nil, nil, errors.New("bot_protection.good_bots of rules_json is not a list")
	}
	added := MissingSearchEngines(list)
	if len(added) == 0 {
		return rules, added, nil
	}
	if len(entries)+len(added) > maxGoodBots {
		return nil, nil, ErrGoodBotsFull
	}
	var stored []GoodBot
	_ = json.Unmarshal(list, &stored)
	for _, id := range added {
		g := searchEngineGoodBot(id)
		// An entry of the customer's own may use the name of the list as its id.
		for n := 2; slices.ContainsFunc(stored, func(s GoodBot) bool { return s.ID == g.ID }); n++ {
			g.ID = fmt.Sprintf("%s-%d", id, n)
		}
		raw, err := json.Marshal(g)
		if err != nil {
			return nil, nil, err
		}
		entries = append(entries, raw)
	}
	value, err := json.Marshal(entries)
	if err != nil {
		return nil, nil, err
	}
	if err := putSetting(top, "bot_protection", "good_bots", value); err != nil {
		return nil, nil, err
	}
	out, err := json.Marshal(top)
	return out, added, err
}
