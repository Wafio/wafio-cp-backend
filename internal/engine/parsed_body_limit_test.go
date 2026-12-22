package engine

import (
	"strings"
	"testing"
)

func TestJSONNameBudget(t *testing.T) {
	v := map[string]any{"aa": []any{"1", []any{"2", "3"}}}
	need := 0
	for _, name := range []string{"json", "json.aa", "json.aa.0", "json.aa.1", "json.aa.1.0", "json.aa.1.1"} {
		need += len(name)
	}
	left := need
	if !jsonNamesFit(v, len("json"), &left) || left != 0 {
		t.Errorf("at the budget: left %d", left)
	}
	left = need - 1
	if jsonNamesFit(v, len("json"), &left) {
		t.Error("one past the budget fits")
	}
}

func TestParseRequestBodyDeepJSON(t *testing.T) {
	const depth = 9999
	body := strings.Repeat("[", depth) + strings.Repeat("1,", 22000) + "1" + strings.Repeat("]", depth)
	if len(body) > MaxBodyParseBytes {
		t.Fatalf("body of %d bytes is not parsed at all", len(body))
	}
	var p *ParsedBody
	got := allocatedBytes(func() { p = ParseRequestBody("application/json", []byte(body)) })
	if p.ParseError == "" || p.JSON == nil || p.JSONFlat != nil {
		t.Errorf("parse error %q, %d flat entries", p.ParseError, len(p.JSONFlat))
	}
	if got > 32<<20 {
		t.Errorf("allocated %d bytes", got)
	}
}

func TestJSONPastNameBudgetKeepsTreeAndValues(t *testing.T) {
	key := strings.Repeat("k", 1000)
	body := `{"` + key + `":["needle",` + strings.Repeat("0,", 5000) + `0]}`
	p := ParseRequestBody("application/json", []byte(body))
	if p.ParseError != "json body exceeds maxJSONFlatNameBytes" || p.JSONFlat != nil {
		t.Fatalf("parse error %q, %d flat entries", p.ParseError, len(p.JSONFlat))
	}
	if all := jsonFieldValue(p, "", ""); !strings.HasPrefix(all, "needle\n0\n") {
		t.Errorf("json reads %d bytes", len(all))
	}
	if first := jsonFieldValue(p, "/"+key+"/0", ""); first != "needle" {
		t.Errorf("pointer reads %q", first)
	}
}

func TestJSONPathsThatShareANameKeepEveryValue(t *testing.T) {
	// The join follows the sorted tree, so the order of keys in the document does not matter.
	for body, want := range map[string]string{
		`{"a":{"b":"attack"},"a.b":"x"}`:   "attack\nx",
		`{"a.b":"x","a":{"b":"attack"}}`:   "attack\nx",
		`{"a":{"b":"x"},"a.b":"attack"}`:   "x\nattack",
		`{"a.b":"attack","a":{"b":"x"}}`:   "x\nattack",
		`{"a":["attack"],"a.0":"x"}`:       "attack\nx",
		`[{"a.b":"x","a":{"b":"attack"}}]`: "attack\nx",
		`{"a.":"x","a":{"":"attack"}}`:     "attack\nx",
		`{"":{"":"attack"},".":"x"}`:       "attack\nx",
	} {
		if got := jsonFieldValue(ParseRequestBody("application/json", []byte(body)), "", ""); got != want {
			t.Errorf("%s: json reads %q, want %q", body, got, want)
		}
	}
}

// Bodies that fill MaxBodyParseBytes in ordinary shapes stay far under the name budget.
func TestParseRequestBodyLargeOrdinaryJSON(t *testing.T) {
	flat := "[" + strings.Repeat("1,", 32000) + "1]"
	rows := `{"data":{"orders":[` + strings.Repeat(`{"customer":{"id":1,"tags":["a","b"]}},`, 1600) + `{}]}}`
	nested := strings.Repeat(`{"level":`, 100) + `"leaf"` + strings.Repeat("}", 100)
	for body, entries := range map[string]int{flat: 32001, rows: 1600 * 3, nested: 1} {
		p := ParseRequestBody("application/json", []byte(body))
		if p.ParseError != "" || len(p.JSONFlat) != entries {
			t.Errorf("%.20s: error %q, %d entries, want %d", body, p.ParseError, len(p.JSONFlat), entries)
		}
	}
}

func TestParseRequestBodyRepeatedFormField(t *testing.T) {
	body := []byte(strings.Repeat("a=x&", MaxBodyParseBytes/4))
	var p *ParsedBody
	got := allocatedBytes(func() { p = ParseRequestBody("application/x-www-form-urlencoded", body) })
	if want := strings.Repeat("x,", MaxBodyParseBytes/4-1) + "x"; p.Form["a"] != want {
		t.Errorf("joined %d bytes, want %d", len(p.Form["a"]), len(want))
	}
	// Copying the joined string for every repeat takes hundreds of MiB.
	if got > 16<<20 {
		t.Errorf("allocated %d bytes", got)
	}
	if p := ParseRequestBody("application/x-www-form-urlencoded", []byte("a=&a=&b=1")); p.Form["a"] != "," || p.Form["b"] != "1" {
		t.Errorf("empty values: %q", p.Form)
	}
}
