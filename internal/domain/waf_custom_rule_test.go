package domain

import (
	"encoding/json"
	"testing"
)

// A save keeps the stored each_value of a condition it does not mention, also after its value was edited
// or the conditions were reordered; false removes it.
func TestKeepEachValue(t *testing.T) {
	stored := `[{"field":"json","operator":"contains","value":"a","each_value":true},
		{"field":"json","operator":"contains","value":"b"},
		{"field":"path","operator":"equals","value":"/x","each_value":true}]`
	for _, tc := range []struct{ name, sent, want string }{
		{"unchanged", `[{"field":"json","operator":"contains","value":"a"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"equals","value":"/x"}]`, "true,-,true"},
		{"reordered", `[{"field":"path","operator":"equals","value":"/x"},{"field":"json","operator":"contains","value":"b"},{"field":"json","operator":"contains","value":"a"}]`, "true,-,true"},
		{"value edited", `[{"field":"json","operator":"contains","value":"a2"},{"field":"json","operator":"contains","value":"b"},{"field":"path","operator":"starts_with","value":"/y"}]`, "true,-,true"},
		{"turned off", `[{"field":"json","operator":"contains","value":"a","each_value":false}]`, "-"},
		{"turned on", `[{"field":"json","operator":"contains","value":"b","each_value":true}]`, "true"},
		{"a new field", `[{"field":"body","operator":"contains","value":"a"}]`, "-"},
		{"one stored condition answers once", `[{"field":"path","operator":"equals","value":"/x"},{"field":"path","operator":"equals","value":"/x"}]`, "true,-"},
	} {
		var had, sent []CustomRuleCondition
		if err := json.Unmarshal([]byte(stored), &had); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(tc.sent), &sent); err != nil {
			t.Fatal(err)
		}
		KeepEachValue(had, sent)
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
		if got != tc.want {
			t.Errorf("%s: each_value %s, want %s", tc.name, got, tc.want)
		}
	}
}
