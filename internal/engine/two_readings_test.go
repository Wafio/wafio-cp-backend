package engine

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// What the decoders read in two ways, and what keeps them company.
var twoReadingParts = []string{
	"&", "&lt", "&lt;", "&copy", "&amp;", "&#60", "&#x3c;", "&#", ";", "=", "x", "1", "a", "A",
	"<", "\\", "\\u{41}", "\\u{", "}", "\\u0041", "\\x3c", "%", "%u", "%uFF1C", "%uff21", "%u003c",
	"%3C", "%25", "dW5p", "b24=", "c2Vs", "ZWN0", "PHN2Zz4", "==", " ", "\n", "-", "_", "+", "/",
	"union", "SElecT", "\uff1c", "\u00a9", "\"", "'", ".", "0",
}

// The same for base64_decode, which reads a value only as a whole.
var base64Parts = []string{
	"c2Vs", "ZWN0", "dW5p", "b24=", "PHN2", "Zz4", "PHN2Zz4", "Pz8_", "=", " ", "\n", "\t", "-", "_", "union",
}

// Over many values and chains: a rule that blocks matches whatever it matched before, and an allow rule
// matches nothing it did not.
func TestABlockRuleKeepsWhatItMatchedAndAnAllowRuleTakesNothingNew(t *testing.T) {
	others := []string{"lowercase", "uppercase", "trim", "url_decode", "remove_whitespace",
		"compress_whitespace", "css_decode", "length", "hex_decode"}
	random := rand.New(rand.NewPCG(1, 2))
	decoders := []string{"base64_decode", "html_entity_decode", "js_decode", "url_decode_uni"}
	for _, decoder := range decoders {
		parts := twoReadingParts
		if decoder == "base64_decode" {
			parts = base64Parts
		}
		parted := 0
		for i := range 40_000 {
			var value strings.Builder
			for range 1 + random.IntN(6) {
				value.WriteString(parts[random.IntN(len(parts))])
			}
			chain := []string{decoder}
			for range random.IntN(3) {
				chain = slices.Insert(chain, random.IntN(len(chain)+1), others[random.IntN(len(others))])
			}
			// Half of the chains have a second of the four, so that what earlier releases made of a text
			// goes on through another of them.
			if random.IntN(2) == 0 {
				chain = slices.Insert(chain, random.IntN(len(chain)+1), decoders[random.IntN(len(decoders))])
			}
			// The text of the chain as this release decodes, and as the earlier ones did.
			now, before := value.String(), value.String()
			for _, name := range chain {
				now = ValidTransforms[name](now)
				if old, ok := earlierTransforms[name]; ok {
					before = old(before)
				} else {
					before = ValidTransforms[name](before)
				}
			}
			if now != before {
				parted++
			}
			// A piece of either text, so that the rule often holds for one of them.
			of := []rune([]string{before, now}[random.IntN(2)])
			needle := "x"
			if len(of) > 0 {
				from := random.IntN(len(of))
				needle = string(of[from:min(len(of), from+1+random.IntN(6))])
			}
			operator := []string{"contains", "starts_with", "equals"}[random.IntN(3)]
			negate := random.IntN(3) == 0
			matches := func(action string) bool {
				rule := CustomGUIRule{ID: "r", Enabled: true, Action: action, Conditions: []RuleCondition{{
					Field: "query", Operator: operator, Value: needle, Negate: negate, CaseSensitive: true,
					Transforms: chain,
				}}}
				ctx := &WAFRuleContext{Query: value.String(), RegexBudget: NewRegexBudget(), Work: NewRuleWork()}
				_, id := EvalGUIRules([]CustomGUIRule{rule}, ctx)
				return id == "r"
			}
			earlier := evalOperator(operator, needle, before, true) != negate
			if earlier && !matches("block") || !earlier && matches("allow") {
				t.Fatalf("%d: %q %v %s %q %v, earlier %v", i, value.String(), chain, operator, needle, negate, earlier)
			}
		}
		// Enough of the values are read in two ways for this to prove something.
		if parted <= 2_000 {
			t.Errorf("%s: only %d values read in two ways", decoder, parted)
		}
	}
}

// Values that transforms read in two ways: the new reading is paid from budgets of its own, so a dry run tests what
// an agent of an earlier release tested.
func TestASecondReadingTakesNothingFromTheBudgetOfTheFirst(t *testing.T) {
	values := []string{"Caf&eacute; menu for the week, prices with tax, open to 22:00 h", strings.Repeat("&lt", 21),
		strings.Repeat("%uFF1C", 10), strings.Repeat("&lt ", 50)}
	one := []string{"html_entity_decode"}
	three := []string{"url_decode_uni", "html_entity_decode", "lowercase"}
	// The value, its transforms, the kilobytes of it in the document and the rules that test them.
	for _, shape := range []struct {
		value             int
		transforms        []string
		kilobytes, others int
	}{
		{0, three, 60, 180}, {1, three, 60, 180}, {2, three, 60, 180}, {3, three, 60, 180},
		{0, one, 980, 30}, {0, three, 980, 10}, {1, one, 980, 30}, {1, three, 980, 10}, {2, three, 980, 10},
		{3, one, 980, 30}, {3, three, 980, 10},
	} {
		held := `"` + values[shape.value] + `",`
		held = strings.Repeat(held, shape.kilobytes*1000/len(held))
		rules := make([]CustomGUIRule, shape.others+1)
		for i := range rules {
			wanted := fmt.Sprintf("zq%dmarker", i)
			if i == shape.others {
				wanted = "zqlast"
			}
			rules[i] = CustomGUIRule{ID: fmt.Sprintf("r%d", i), Enabled: true, Priority: i, Logic: "and", Action: "block",
				Conditions: []RuleCondition{{Field: "json:/a", Operator: "starts_with", Value: wanted, EachValue: true, Transforms: shape.transforms}}}
		}
		for _, last := range []string{"zqlast", "end"} {
			body := `{"a":[` + held + `"` + last + `"]}`
			ctx := &WAFRuleContext{Method: "POST", Path: "/p", URI: "/p", Body: body[:4096], BodySize: int64(len(body)),
				BodyTruncated: true, Parsed: ParseRequestBody("application/json", []byte(body)),
				RegexBudget: NewRegexBudget(), Work: NewRuleWork()}
			_, id := EvalGUIRules(rules, ctx)
			want := ""
			if last == "zqlast" {
				want = fmt.Sprintf("r%d", shape.others)
			}
			if coverage := ctx.Coverage(); id != want || len(coverage) != 0 {
				t.Errorf("value %d, %d transforms, %d KB, %s: matched %q, coverage %v", shape.value, len(shape.transforms), shape.kilobytes, last, id, coverage)
			}
		}
	}
}
