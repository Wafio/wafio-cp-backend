package engine

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func noise(alphabet string, n int) string {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

// An agent has no lazy DFA for a pattern with \B that can match no text.
func TestPatternsWithoutALazyDFA(t *testing.T) {
	for pattern, want := range map[string]bool{
		`\B`: true, `x|\B`: true, `\Ba*`: true, `(\B)+`: true, `z{2}x|^\B$`: true,
		`\Bx`: false, `a\B.`: false, `\b`: false, `a*`: false, `[\\B]`: false,
	} {
		if got := ruleRegexLookup(pattern); got.re == nil || got.noDFA != want {
			t.Errorf("%q: without a lazy DFA %v (usable %v), want %v", pattern, got.noDFA, got.re != nil, want)
		}
	}
}

func TestLazySure(t *testing.T) {
	text := noise("abcdefgh \n.=", 64<<10)
	gaps := noise("ab", 64<<10)
	for _, tc := range []struct {
		pattern, value string
		want           bool
	}{
		{`union\s+select`, text, true},
		{`(?i)\b(union|select|insert|delete)\b.{0,8}from`, strings.Repeat("select name from users; ", 2000), true},
		{`(?m)^abc$|\bdef\b`, text, true},
		{`a{200}`, strings.Repeat("a", 64<<10), true},
		// Where the last hundred characters had an "a" is part of the state.
		{`a[ab]{100}c`, gaps, false},
		{`a.{100}b`, noise("acd", 64<<10), false},
	} {
		if _, got := NewDryRunWork().lazySure(tc.pattern, tc.value); got != tc.want {
			t.Errorf("%q: sure %v, want %v", tc.pattern, got, tc.want)
		}
	}

	// The states of one text stay for the next, as in an agent's cache.
	w := NewDryRunWork()
	parts := []string{gaps[:150], gaps[150:300], gaps[300:450], gaps[450:600], gaps[600:750]}
	sure := 0
	for _, part := range parts {
		if _, ok := w.lazySure(`a[ab]{100}c`, part); ok {
			sure++
		}
	}
	if sure == 0 || sure == len(parts) {
		t.Errorf("%d of %d parts sure, want the first ones only", sure, len(parts))
	}
}

// What an agent's DFA builds comes out of the same budget: after many patterns that build much, a dry
// run is not sure the agent reads the later ones.
func TestStatesCostTheAgentsBudget(t *testing.T) {
	for n, unsure := range map[int]bool{20: false, 200: true} {
		rules := make([]CustomGUIRule, n)
		for i := range rules {
			rules[i] = CustomGUIRule{ID: fmt.Sprint(i), Enabled: true, Action: "block", Conditions: []RuleCondition{
				{Field: "query", Operator: "matches", Value: fmt.Sprintf(`a[ab]{6}c%d`, i)},
			}}
		}
		ctx := &WAFRuleContext{Query: noise("ab", 4000), RegexBudget: NewRegexBudget(), Work: NewRuleWork(), CPU: NewDryRunWork()}
		EvalGUIRules(rules, ctx)
		if ctx.RegexBudget.Uncertain() != unsure || ctx.RegexBudget.Exhausted() {
			t.Errorf("%d rules: not certain %v, want %v; budget spent %v", n, ctx.RegexBudget.Uncertain(), unsure, ctx.RegexBudget.Exhausted())
		}
	}
}

// The budgets of an agent for a lazy DFA, in MiB of text read.
func TestAgentRegexBudgets(t *testing.T) {
	long := ruleRegexEntry{insts: 1 << 20} // past the budget of the pattern's own matcher
	for name, tc := range map[string]struct {
		mib    int
		charge func(*RegexBudget) bool
	}{
		"text": {256, func(b *RegexBudget) bool { ok, _ := b.chargeText(long, 1<<20, false); return ok }},
		"json": {160, func(b *RegexBudget) bool { return b.chargeJSON(1<<20, false) }},
	} {
		b, read := NewRegexBudget(), 0
		for read < 2000 && tc.charge(b) {
			read++
		}
		if read != tc.mib {
			t.Errorf("%s: %d MiB, want %d", name, read, tc.mib)
		}
	}
}

// A JSON value whose pattern has no lazy DFA is read by the pattern's own matcher only while that is
// short.
func TestJSONWithoutALazyDFA(t *testing.T) {
	for name, tc := range map[string]struct {
		length  int
		matched bool
		unread  []string
	}{
		"short": {100, true, nil},
		"long":  {4000, false, []string{CoverageRegexBudget}},
	} {
		body := `{"a":"` + strings.Repeat("z", tc.length) + `x"}`
		ctx := &WAFRuleContext{
			Body: body, BodySize: int64(len(body)), Parsed: ParseRequestBody("application/json", []byte(body)),
			RegexBudget: NewRegexBudget(), Work: NewRuleWork(),
		}
		rules := []CustomGUIRule{{ID: "r", Enabled: true, Action: "block", Conditions: []RuleCondition{
			{Field: "json:/a", Operator: "matches", Value: `z{100}x|z{99}x|^\B$`},
		}}}
		_, id := EvalGUIRules(rules, ctx)
		if (id == "r") != tc.matched || !slices.Equal(ctx.Coverage(), tc.unread) {
			t.Errorf("%s: matched %v, coverage %v, want %v, %v", name, id == "r", ctx.Coverage(), tc.matched, tc.unread)
		}
	}
}
