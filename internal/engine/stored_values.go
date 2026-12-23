package engine

import (
	"encoding/json"
	"strings"
)

// StoredValues are the values that the config or rule a save replaces already holds. The save takes
// such a value unchanged without checking it, and a list over its limit that did not grow, so a
// limit added later refuses nothing that is stored. A rollback uses one to mark what it does not
// parse. A nil StoredValues holds nothing.
type StoredValues struct {
	load   func() []byte // the live rules_json, read on the first question
	values map[storedValue]bool
	lists  map[string]int // entries per list
	used   bool
}

type storedValue struct{ kind, value string }

// Kinds of stored value, and the list names of the tuning targets. A User-Agent list and its entries
// go by the name of the list.
const (
	storedPath           = "path"
	storedCondition      = "condition"
	storedComponent      = "component"
	storedRegexComponent = "regex component"
	storedRuleTarget     = "target" // the component list of a custom rule
	// One name for the component lists of all paths, so a renamed path rule keeps its list.
	storedPathTarget = "path target"
)

// NewStoredConfig holds the values of the live rules_json that load returns. load runs only when a
// save has a value to ask about.
func NewStoredConfig(load func() []byte) *StoredValues {
	return &StoredValues{load: load, values: map[storedValue]bool{}, lists: map[string]int{}}
}

// NewStoredRule holds the regex conditions and the tuning target of a stored custom rule.
func NewStoredRule(conds []RuleCondition, target TuningTarget) *StoredValues {
	s := &StoredValues{values: map[storedValue]bool{}, lists: map[string]int{}}
	for _, c := range conds {
		if isRegexOperator(strings.ToLower(strings.TrimSpace(c.Operator))) {
			s.values[storedValue{storedCondition, c.Value}] = true
		}
	}
	s.addTarget(storedRuleTarget, target)
	return s
}

// Used reports that a check passed because of a stored value, so the save depends on what was read.
func (s *StoredValues) Used() bool { return s != nil && s.used }

// holds reports that value is stored as this kind.
func (s *StoredValues) holds(kind, value string) bool {
	if s == nil {
		return false
	}
	s.read()
	found := s.values[storedValue{kind, value}]
	s.used = s.used || found
	return found
}

// tooLong reports a list of n entries that is over limit and longer than the stored one.
func (s *StoredValues) tooLong(list string, n, limit int) bool {
	if n <= limit {
		return false
	}
	if s == nil {
		return true
	}
	s.read()
	if n > s.lists[list] {
		return true
	}
	s.used = true
	return false
}

// read fills the values of a config on the first question.
func (s *StoredValues) read() {
	if s.load == nil {
		return
	}
	data, _ := NormalizeRulesJSON(s.load())
	s.load = nil
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil {
		return
	}
	for _, l := range uaListsOf(top) {
		s.lists[l.name] = len(l.entries)
		for _, e := range l.entries {
			// The dashboard trims entries on save, so both sides of the comparison are trimmed.
			s.values[storedValue{l.name, strings.TrimSpace(e)}] = true
		}
	}
	for _, e := range pathLimits(top) {
		if e.Match == "regex" {
			s.values[storedValue{storedPath, e.Path}] = true
		}
		if e.Tuning != nil {
			s.addTarget(storedPathTarget, e.Tuning.Target)
		}
	}
}

func (s *StoredValues) addTarget(list string, t TuningTarget) {
	regex := isRegexTarget(t)
	s.lists[list] = max(s.lists[list], len(t.Components))
	for _, c := range t.Components {
		s.values[storedValue{storedComponent, c}] = true
		if regex {
			s.values[storedValue{storedRegexComponent, c}] = true
		}
	}
}

// uaList is one User-Agent list of a rules_json. The agent joins the entries of a joined list into
// one regex; good bots it compiles one by one.
type uaList struct {
	name    string
	entries []string
	joined  bool
}

// uaListsOf reads the User-Agent lists. A section that does not decode is one the parser drops.
func uaListsOf(top map[string]json.RawMessage) []uaList {
	var lists []uaList
	if bot := decodeSection[BotProtectionConfig](top["bot_protection"]); bot != nil {
		lists = append(lists,
			uaList{"bot_protection.ua_blocklist", bot.UABlocklist, true},
			uaList{"bot_protection.ua_allowlist", bot.UAAllowlist, true})
	}
	if challenge := decodeSection[ChallengeConfig](top["challenge"]); challenge != nil {
		lists = append(lists, uaList{"challenge.good_bot_allowlist", challenge.GoodBotAllowlist, false})
	}
	return lists
}

// pathLimit is what of a path exception the save limits apply to.
type pathLimit struct {
	Path   string            `json:"path"`
	Match  string            `json:"match"`
	Tuning *PathTuningConfig `json:"tuning"`
}

// pathLimits reads the path exceptions. A list that does not decode is left to the parser, which
// refuses it.
func pathLimits(top map[string]json.RawMessage) []pathLimit {
	var list []pathLimit
	if json.Unmarshal(top["path_exceptions"], &list) != nil {
		return nil
	}
	return list
}
