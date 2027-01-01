package engine

import (
	"encoding/json"
	"fmt"
	"slices"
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
	storedOperator       = "operator"
	storedTransform      = "transform"
	// One name for the component lists of all paths, so a renamed path rule keeps its list.
	storedPathTarget  = "path target"
	storedPathIP      = "path ip"
	storedPathKey     = "path key"
	storedFieldSource = "field source"
	storedMatchPath   = "match path" // the match type and the path
)

// NewStoredConfig holds the values of the live rules_json that load returns. load runs only when a
// save has a value to ask about.
func NewStoredConfig(load func() []byte) *StoredValues {
	return &StoredValues{load: load, values: map[storedValue]bool{}, lists: map[string]int{}}
}

// NewStoredRule holds the regex conditions, the operator and transform names and the tuning target
// of a stored custom rule.
func NewStoredRule(conds []RuleCondition, target TuningTarget) *StoredValues {
	s := &StoredValues{values: map[storedValue]bool{}, lists: map[string]int{}}
	for _, c := range conds {
		if isRegexOperator(strings.ToLower(strings.TrimSpace(c.Operator))) {
			s.values[storedValue{storedCondition, c.Value}] = true
		}
		s.values[storedValue{storedOperator, c.Operator}] = true
		for _, t := range c.Transforms {
			s.values[storedValue{storedTransform, t}] = true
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
	var paths []PathExceptionConfig
	// A list that does not decode is left to the parser, which refuses it.
	_ = json.Unmarshal(top["path_exceptions"], &paths)
	for i := range paths {
		s.values[storedValue{storedMatchPath, matchKind(paths[i].Match) + " " + paths[i].Path}] = true
		for _, k := range paths[i].aesKeys() {
			s.values[storedValue{storedPathKey, k.value}] = true
		}
		for _, fr := range paths[i].FieldRules {
			s.values[storedValue{storedFieldSource, fr.Source}] = true
		}
		if ip := paths[i].IPRules; ip != nil {
			for _, entry := range ip.IPs {
				s.values[storedValue{storedPathIP, entry}] = true
			}
		}
	}
	for _, e := range pathLimits(top) {
		if e.Match == "regex" {
			s.values[storedValue{storedPath, e.Path}] = true
		}
		// The fields of an exemption do not let a later effect over the whole request keep them as its target.
		if e.Tuning != nil && len(e.Tuning.Effect.SkipSemanticInTarget) == 0 {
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

// Operator is the name that op means, when the stored rule spells a known operator with other letter case or
// with spaces around it; else op as it is. A save writes this, so that the rule then does what it says.
func (s *StoredValues) Operator(op string) string {
	if name, loose := meantOperator(op); loose && s.holds(storedOperator, op) {
		return name
	}
	return op
}

// Transform is Operator for a transform name.
func (s *StoredValues) Transform(t string) string {
	if name, loose := meantTransform(t); loose && s.holds(storedTransform, t) {
		return name
	}
	return t
}

// meantOperator is the known operator that op spells with other case or with spaces around it.
func meantOperator(op string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(op))
	return name, name != op && knownConditionOperators[name]
}

func meantTransform(t string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(t))
	_, known := ValidTransforms[name]
	return name, name != t && known
}

// agentReads reports whether the agent has something to read for a field name. The part before a colon counts in
// any letter case, and nothing is trimmed.
func agentReads(field string) bool {
	base, name, named := strings.Cut(field, ":")
	switch base = strings.ToLower(base); base {
	case "header", "cookie", "form", "multipart", "param":
		return name != ""
	case "query":
		return !named || name != ""
	case "json":
		return name == "" || strings.HasPrefix(name, "/")
	}
	_, known := conditionFieldBases[base]
	return known
}

// SpellingProblems are the names that conditions carry and the agent does not know. It matches an operator and a
// transform as written, so such an operator never holds (a negated one always does) and such a transform is
// skipped, and it reads nothing for such a field. One line for each, which says what to write where a save
// corrects the name.
func SpellingProblems(conds []RuleCondition) []string {
	var out []string
	for i, c := range conds {
		if !agentReads(c.Field) {
			why := "is unknown and saving does not correct it"
			if base, _, _ := strings.Cut(c.Field, ":"); strings.EqualFold(base, "json") {
				why = `reads as empty, a JSON pointer starts with "/"`
			}
			out = append(out, fmt.Sprintf("condition %d does not depend on the request: field %.30q %s", i+1, c.Field, why))
		}
		if !knownConditionOperators[c.Operator] {
			effect := "has no effect"
			if c.Negate {
				effect = "is negated and always holds"
			}
			if name, loose := meantOperator(c.Operator); loose {
				out = append(out, fmt.Sprintf("condition %d %s: operator spelled %.30q, write %q", i+1, effect, c.Operator, name))
			} else {
				out = append(out, fmt.Sprintf("condition %d %s: operator %.30q is unknown and saving does not correct it", i+1, effect, c.Operator))
			}
		}
		for _, t := range c.Transforms {
			if _, known := ValidTransforms[t]; known {
				continue
			}
			if name, loose := meantTransform(t); loose {
				out = append(out, fmt.Sprintf("condition %d: a transform has no effect: spelled %.30q, write %q", i+1, t, name))
			} else {
				out = append(out, fmt.Sprintf("condition %d: a transform has no effect: %.30q is unknown and saving does not correct it", i+1, t))
			}
		}
	}
	return out
}

// CorrectedSpellings names the operators and transforms that stored spells so that they have no effect and
// that saved has as they are meant. One line for each name.
func CorrectedSpellings(stored, saved []RuleCondition) []string {
	operators, transforms := map[string]bool{}, map[string]bool{}
	for _, c := range saved {
		operators[c.Operator] = true
		for _, t := range c.Transforms {
			transforms[t] = true
		}
	}
	var out []string
	note := func(kind, was, meant string, held map[string]bool) {
		line := fmt.Sprintf("%s %.30q is now %q", kind, was, meant)
		if !held[was] && held[meant] && !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	for _, c := range stored {
		if name, loose := meantOperator(c.Operator); loose {
			note("operator", c.Operator, name, operators)
		}
		for _, t := range c.Transforms {
			if name, loose := meantTransform(t); loose {
				note("transform", t, name, transforms)
			}
		}
	}
	return out
}

// Respelled is a copy of conds with those names as they are meant, for the checks of a dry run.
func Respelled(conds []RuleCondition) []RuleCondition {
	out := slices.Clone(conds)
	for i := range out {
		c := &out[i]
		if name, loose := meantOperator(c.Operator); loose {
			c.Operator = name
		}
		c.Transforms = slices.Clone(c.Transforms)
		for j, t := range c.Transforms {
			if name, loose := meantTransform(t); loose {
				c.Transforms[j] = name
			}
		}
	}
	return out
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
