package engine_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// The cases of testdata/rule_cases.json run on a WAF agent too (wafio-agent-waf has the same file):
// which rule a request matches, and what the decision says was not read.
type ruleCase struct {
	Name        string                 `json:"name"`
	Rules       []engine.CustomGUIRule `json:"rules"`
	ContentType string                 `json:"content_type"`
	Body        caseBody               `json:"body"`
	Query       string                 `json:"query"`
	Headers     map[string][]string    `json:"headers"`
	Cookies     map[string][]string    `json:"cookies"`
	Want        struct {
		Matched  bool     `json:"matched"`
		Coverage []string `json:"coverage"`
	} `json:"want"`
}

// caseBody is one text, or pieces with the number of times each stands.
type caseBody string

func (b *caseBody) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) == nil {
		*b = caseBody(text)
		return nil
	}
	var pieces [][]any
	if err := json.Unmarshal(data, &pieces); err != nil {
		return err
	}
	var out strings.Builder
	for _, p := range pieces {
		piece, _ := p[0].(string)
		times, _ := p[1].(float64)
		out.WriteString(strings.Repeat(piece, int(times)))
	}
	*b = caseBody(out.String())
	return nil
}

// shownAndMore splits the values of each name as a dry run sample does: a condition shows the value at
// shownAt, the first of a header and the last of a cookie.
func shownAndMore(values map[string][]string, shownAt func(n int) int) (map[string]string, []engine.FormValue) {
	shown, more := map[string]string{}, []engine.FormValue(nil)
	for name, list := range values {
		at := shownAt(len(list))
		shown[name] = list[at]
		for i, v := range list {
			if i != at {
				more = append(more, engine.FormValue{Name: name, Value: v})
			}
		}
	}
	return shown, more
}

func TestRuleCasesAnswerAsAnAgentDoes(t *testing.T) {
	raw, err := os.ReadFile("testdata/rule_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []ruleCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		headers, moreHeaders := shownAndMore(c.Headers, func(int) int { return 0 })
		cookies, moreCookies := shownAndMore(c.Cookies, func(n int) int { return n - 1 })
		body := string(c.Body)
		ctx := &engine.WAFRuleContext{
			Method: "POST", Path: "/p", Query: c.Query, URI: "/p",
			Headers: headers, MoreHeaders: moreHeaders, Cookies: cookies, MoreCookies: moreCookies,
			Body: body[:min(len(body), 4096)], BodySize: int64(len(body)), BodyTruncated: len(body) > 4096,
			Parsed:      engine.ParseRequestBody(c.ContentType, []byte(body)),
			RegexBudget: engine.NewRegexBudget(),
			Work:        engine.NewRuleWork(),
		}
		_, id := engine.EvalGUIRules(c.Rules, ctx)
		coverage := ctx.Coverage()
		slices.Sort(coverage)
		if (id == "r") != c.Want.Matched || !slices.Equal(coverage, c.Want.Coverage) {
			t.Errorf("%s: matched %v, coverage %v, want %v, %v", c.Name, id == "r", coverage, c.Want.Matched, c.Want.Coverage)
		}
	}
}
