package domain

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A save keeps the stored each_value of a condition it does not mention, also after its value was edited
// or the conditions were reordered; false removes it. It moves to no other condition: where it cannot be
// told which one is replaced, it is off and the save says for which.
func TestKeepEachValue(t *testing.T) {
	stored := `[{"field":"json","operator":"contains","value":"a","each_value":true},
		{"field":"json","operator":"contains","value":"b"},
		{"field":"path","operator":"equals","value":"/x","each_value":true}]`
	for _, tc := range []struct{ name, sent, want, unsure string }{
		{"unchanged", `[{"field":"json","operator":"contains","value":"a"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"equals","value":"/x"}]`, "true,-,true", "[]"},
		{"reordered", `[{"field":"path","operator":"equals","value":"/x"},{"field":"json","operator":"contains","value":"b"},{"field":"json","operator":"contains","value":"a"}]`, "true,-,true", "[]"},
		{"value edited", `[{"field":"json","operator":"contains","value":"a2"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"equals","value":"/y"}]`, "true,-,true", "[]"},
		{"two edited and reordered", `[{"field":"json","operator":"contains","value":"b2"},{"field":"json","operator":"contains","value":"a2"}]`, "-,-", "[1 2]"},
		{"one replaced by another kind", `[{"field":"json","operator":"contains","value":"b"},{"field":"json","operator":"equals","value":"new"}]`, "-,-", "[2]"},
		{"operator edited", `[{"field":"path","operator":"starts_with","value":"/x"}]`, "-", "[1]"},
		{"one removed", `[{"field":"json","operator":"contains","value":"b"}]`, "-", "[]"},
		{"turned off", `[{"field":"json","operator":"contains","value":"a","each_value":false}]`, "-", "[]"},
		{"turned on", `[{"field":"json","operator":"contains","value":"b","each_value":true}]`, "true", "[]"},
		{"said for an edited one", `[{"field":"path","operator":"starts_with","value":"/x","each_value":true}]`, "true", "[]"},
		{"field changed", `[{"field":"body","operator":"contains","value":"a"}]`, "-", "[1]"},
		{"field changed, each_value said", `[{"field":"body","operator":"contains","value":"a","each_value":false}]`, "-", "[]"},
		{"a condition added", `[{"field":"json","operator":"contains","value":"a"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"equals","value":"/x"},{"field":"body","operator":"contains","value":"c"}]`, "true,-,true,-", "[]"},
		{"one stored condition answers once", `[{"field":"json","operator":"contains","value":"a"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"equals","value":"/x"},{"field":"path","operator":"equals","value":"/x"}]`, "true,-,true,-", "[]"},
	} {
		var had, sent []CustomRuleCondition
		if err := json.Unmarshal([]byte(stored), &had); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(tc.sent), &sent); err != nil {
			t.Fatal(err)
		}
		unsure := KeepEachValue(had, sent)
		got := ""
		for i, c := range sent {
			if i > 0 {
				got += ","
			}
			switch {
			case c.EachValue == nil:
				got += "-"
			case *c.EachValue:
				got += "true"
			default:
				got += "false"
			}
		}
		if got != tc.want || fmt.Sprint(unsure) != tc.unsure {
			t.Errorf("%s: each_value %s unsure %v, want %s %s", tc.name, got, unsure, tc.want, tc.unsure)
		}
	}
	if got := EachValueNote([]int{1, 3}); !strings.Contains(got, "condition 1, 3:") {
		t.Errorf("note %q", got)
	}
}

// A preview reads a saved rule's each_value as a save of the same conditions would keep it.
func TestPreviewEachValue(t *testing.T) {
	on := true
	saved := CustomRule{ID: "r", Mode: "gui", Conditions: []CustomRuleCondition{
		{Field: "json", Operator: "contains", Value: "a", EachValue: &on},
		{Field: "path", Operator: "equals", Value: "/x"},
	}}
	for _, tc := range []struct {
		name, id string
		sent     []CustomRuleCondition
		want     bool
	}{
		{"same conditions, reordered", "", []CustomRuleCondition{{Field: "path", Operator: "equals", Value: "/x"}, {Field: "json", Operator: "contains", Value: "a"}}, true},
		{"edited, the rule named", "r", []CustomRuleCondition{{Field: "json", Operator: "contains", Value: "a2"}}, true},
		{"edited, no rule named", "", []CustomRuleCondition{{Field: "json", Operator: "contains", Value: "a2"}}, false},
		{"a new rule", "", []CustomRuleCondition{{Field: "json", Operator: "contains", Value: "a"}}, false},
	} {
		PreviewEachValue([]CustomRule{saved}, tc.id, tc.sent)
		got := slices.ContainsFunc(tc.sent, func(c CustomRuleCondition) bool { return isSet(c.EachValue) })
		if got != tc.want {
			t.Errorf("%s: each_value %v, want %v", tc.name, got, tc.want)
		}
	}
}
