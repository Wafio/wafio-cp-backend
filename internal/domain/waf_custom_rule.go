package domain

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// CustomRule is an app-scoped WAF custom rule (GUI, script, or tuning mode).
type CustomRule struct {
	ID             string                `json:"id"`
	AppID          string                `json:"app_id"`
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	Enabled        bool                  `json:"enabled"`
	Priority       int                   `json:"priority"`
	Mode           string                `json:"mode"`
	Conditions     []CustomRuleCondition `json:"conditions"`
	ConditionLogic string                `json:"condition_logic"`
	Action         string                `json:"action"`
	Script         string                `json:"script"`
	Tuning         *CustomRuleTuning     `json:"tuning,omitempty"`
	CreatedAt      time.Time             `json:"created_at"`
	UpdatedAt      time.Time             `json:"updated_at"`
	// RegexError is computed per response, not stored: why a regex of the
	// rule (condition or tuning target) is invalid or over the program
	// budget, "" when all are usable. Agents drop such a rule at load, so the dashboard can
	// badge it.
	RegexError string `json:"regex_error"`
	// SpellingError is computed per response, not stored: which field, operator or transform names of the rule the
	// agent does not know, "" when none. Saving the rule corrects operator and transform names that differ in case or spaces only.
	SpellingError string `json:"spelling_error"`
	// SpellingCorrected is computed per update, not stored: which of those names it changed to the meant
	// ones. "" otherwise.
	SpellingCorrected string `json:"spelling_corrected,omitempty"`
	// EachValueNote is computed per save, not stored: which conditions lost each_value because it could
	// not be told what they replace (see KeepEachValue). "" otherwise.
	EachValueNote string `json:"each_value_note,omitempty"`
}

// CustomRuleCondition is a single predicate in a GUI rule.
// V2 optional knobs (negate, case_sensitive, transforms, body_scope) are
// backward compatible: old {field,operator,value} triples stay valid.
type CustomRuleCondition struct {
	Field         string   `json:"field"`
	Operator      string   `json:"operator"`
	Value         string   `json:"value"`
	Negate        bool     `json:"negate,omitempty"`
	CaseSensitive bool     `json:"case_sensitive,omitempty"`
	Transforms    []string `json:"transforms,omitempty"`
	// BodyScope restricts JSON-body matching to keys ("key"), values
	// ("value"), or both ("all", default). GUI rules only.
	BodyScope string `json:"body_scope,omitempty"`
	// EachValue lets a condition of a block, challenge or log rule also hold for any one value of its
	// target. GUI rules only. Stored as true or not at all; nil in a request means the client did not
	// say (see KeepEachValue).
	EachValue *bool `json:"each_value,omitempty"`
}

// KeepEachValue gives each condition of sent that has no each_value the value of the stored condition it
// replaces, so that an editor that does not know the field changes nothing by saving. That is the stored
// condition equal in everything else, or else, when one condition of a field is left on each side and
// both have the same operator, that one. Where it cannot be told, each_value is off, and the numbers
// (from 1) of those conditions of sent are returned: those that may replace a stored one with each_value,
// of their own field or of a field that has none left. A false is then dropped: it is stored as absent.
func KeepEachValue(stored, sent []CustomRuleCondition) (unsure []int) {
	used := make([]bool, len(stored))
	matched := make([]bool, len(sent))
	keep := func(i, j int) {
		matched[i], used[j] = true, true
		if sent[i].EachValue == nil {
			sent[i].EachValue = stored[j].EachValue
		}
	}
	for i, a := range sent {
		for j, b := range stored {
			if !used[j] && sameBut(a, b) {
				keep(i, j)
				break
			}
		}
	}
	// What is left of each field, before any of it is paired.
	leftSent, leftStored := map[string]int{}, map[string][]int{}
	for i, c := range sent {
		if !matched[i] {
			leftSent[c.Field]++
		}
	}
	for j, c := range stored {
		if !used[j] {
			leftStored[c.Field] = append(leftStored[c.Field], j)
		}
	}
	// A stored condition with each_value whose field none of the rest of sent has: its field may have
	// been changed to theirs.
	moved := false
	for field, left := range leftStored {
		moved = moved || leftSent[field] == 0 && slices.ContainsFunc(left, func(j int) bool { return isSet(stored[j].EachValue) })
	}
	for i, c := range sent {
		if matched[i] {
			continue
		}
		left := leftStored[c.Field]
		if len(left) == 1 && leftSent[c.Field] == 1 && stored[left[0]].Operator == c.Operator {
			keep(i, left[0])
		} else if c.EachValue == nil && (moved || slices.ContainsFunc(left, func(j int) bool { return isSet(stored[j].EachValue) })) {
			unsure = append(unsure, i+1)
		}
	}
	for i := range sent {
		if !isSet(sent[i].EachValue) {
			sent[i].EachValue = nil
		}
	}
	return unsure
}

func isSet(flag *bool) bool { return flag != nil && *flag }

// PreviewEachValue is KeepEachValue for conditions that are not being saved: against the gui rule of
// stored that has ruleID, or else against one whose conditions are all there is in sent. It returns the
// note of a save.
func PreviewEachValue(stored []CustomRule, ruleID string, sent []CustomRuleCondition) string {
	for _, r := range stored {
		if r.ID == ruleID && r.Mode == "gui" {
			return EachValueNote(KeepEachValue(r.Conditions, sent))
		}
	}
	for _, r := range stored {
		if r.Mode == "gui" && sameConditions(r.Conditions, sent) {
			return EachValueNote(KeepEachValue(r.Conditions, sent))
		}
	}
	return ""
}

// sameConditions reports whether the two have the same conditions in any order, each_value aside.
func sameConditions(a, b []CustomRuleCondition) bool {
	if len(a) != len(b) {
		return false
	}
	used := make([]bool, len(b))
	for _, c := range a {
		found := false
		for j := 0; !found && j < len(b); j++ {
			if !used[j] && sameBut(c, b[j]) {
				used[j], found = true, true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// sameBut reports whether two conditions are equal in everything but each_value.
func sameBut(a, b CustomRuleCondition) bool {
	return a.Field == b.Field && a.Operator == b.Operator && a.Value == b.Value && a.Negate == b.Negate &&
		a.CaseSensitive == b.CaseSensitive && a.BodyScope == b.BodyScope && slices.Equal(a.Transforms, b.Transforms)
}

// EachValueNote says which conditions KeepEachValue could not tell, "" for none.
func EachValueNote(unsure []int) string {
	if len(unsure) == 0 {
		return ""
	}
	numbers := make([]string, len(unsure))
	for i, n := range unsure {
		numbers[i] = strconv.Itoa(n)
	}
	return "each_value is off for condition " + strings.Join(numbers, ", ") +
		": it cannot be told which stored condition, if any, it replaces; send each_value to set it"
}

// EachValueConditions names the conditions of the rule that have each_value, as "field operator value"
// with a long value cut.
func (r CustomRule) EachValueConditions() (names []string) {
	conds := r.Conditions
	if r.Mode == "tuning" && r.Tuning != nil {
		conds = r.Tuning.Scope.Conditions
	}
	for _, c := range conds {
		if isSet(c.EachValue) {
			value := []rune(c.Value)
			if len(value) > 64 {
				value = append(value[:64], '…')
			}
			names = append(names, c.Field+" "+c.Operator+" "+string(value))
		}
	}
	return names
}

// CustomRuleTuning is the config payload of a mode="tuning" rule:
// WHEN (Scope), for TARGET components, the semantic engines are skipped,
// held to LOG, or have their scan mode switched. Engine "crs" and scan_mode
// crs_only are accepted from older clients and stores and have no effect.
type CustomRuleTuning struct {
	Scope  CustomRuleTuningScope  `json:"scope"`
	Target CustomRuleTuningTarget `json:"target"`
	Engine string                 `json:"engine"` // semantic | both (crs: accepted, ignored)
	Effect CustomRuleTuningEffect `json:"effect"`
}

type CustomRuleTuningScope struct {
	Logic      string                `json:"logic"` // and | or
	Conditions []CustomRuleCondition `json:"conditions"`
}

type CustomRuleTuningTarget struct {
	// Components are request parts this tuning applies to:
	// "request" (whole request), "query:<name>", "form:<field>",
	// "json:<pointer>", "header:<name>", "cookie:<name>",
	// "multipart:filename", "args" (all query+form args).
	Components []string `json:"components"`
	// Match selects how component names compare: exact | prefix | regex | any.
	Match string `json:"match"`
}

type CustomRuleTuningEffect struct {
	// SkipSemantic lists semantic engine names ("sql", "xss") or "*" to skip.
	SkipSemantic []string `json:"skip_semantic,omitempty"`
	// SkipSemanticInTarget lists engines that do not read the fields of the body named by the target.
	SkipSemanticInTarget []string `json:"skip_semantic_in_target,omitempty"`
	// ScanMode switches the engine pipeline within this scope:
	// default | semantic_only | both | disabled (crs_only is stored as default).
	ScanMode string `json:"scan_mode,omitempty"`
	// Action "log" records a blocking detection of a matched request as LOG and lets the request
	// through. It is the only value a save accepts.
	Action string `json:"action,omitempty"`
	// Weaken is the key of a rule written before Action. It is read and never written: a save turns
	// it into Action "log" or drops it.
	Weaken *CustomRuleTuningWeaken `json:"weaken,omitempty"`
}

type CustomRuleTuningWeaken struct {
	// SensitivityDelta lowers the effective sensitivity floor
	// (e.g. -1 makes rules above userSensitivity-1 drop).
	SensitivityDelta int `json:"sensitivity_delta,omitempty"`
	// ScoreMultiplier scales engine scores within scope (0-1).
	ScoreMultiplier float64 `json:"score_multiplier,omitempty"`
	// ThresholdDelta raises decision thresholds within scope.
	ThresholdDelta *CustomRuleTuningThresholdDelta `json:"threshold_delta,omitempty"`
}

type CustomRuleTuningThresholdDelta struct {
	Block int `json:"block,omitempty"`
	Log   int `json:"log,omitempty"`
}
