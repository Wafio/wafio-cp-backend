package engine

import (
	"strings"
	"testing"
)

func TestParseRequestBodyDeepJSON(t *testing.T) {
	const depth = 9999
	body := strings.Repeat("[", depth) + strings.Repeat("1,", 22000) + "1" + strings.Repeat("]", depth)
	if len(body) > MaxBodyParseBytes {
		t.Fatalf("body of %d bytes is not parsed at all", len(body))
	}
	var p *ParsedBody
	var text string
	got := allocatedBytes(func() {
		p = ParseRequestBody("application/json", []byte(body))
		text = jsonFieldValue(p, "", "", true)
	})
	if p.ParseError != "" || strings.Count(text, "1") != 22001 {
		t.Errorf("parse error %q, %d bytes of text", p.ParseError, len(text))
	}
	if got > 32<<20 {
		t.Errorf("allocated %d bytes", got)
	}
}

func TestJSONUnderLongNamesKeepsEveryValue(t *testing.T) {
	key := strings.Repeat("k", 1000)
	body := `{"` + key + `":["needle",` + strings.Repeat("0,", 5000) + `0]}`
	p := ParseRequestBody("application/json", []byte(body))
	if p.ParseError != "" {
		t.Fatalf("parse error %q", p.ParseError)
	}
	if all := jsonFieldValue(p, "", "", true); !strings.HasPrefix(all, "needle\n0\n") {
		t.Errorf("json reads %d bytes", len(all))
	}
	if first := jsonFieldValue(p, "/"+key+"/0", "", true); first != "needle" {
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
		if got := jsonFieldValue(ParseRequestBody("application/json", []byte(body)), "", "", true); got != want {
			t.Errorf("%s: json reads %q, want %q", body, got, want)
		}
	}
}

// Ordinary shapes read every scalar, one a line.
func TestParseRequestBodyLargeOrdinaryJSON(t *testing.T) {
	flat := "[" + strings.Repeat("1,", 32000) + "1]"
	rows := `{"data":{"orders":[` + strings.Repeat(`{"customer":{"id":1,"tags":["a","b"]}},`, 1600) + `{}]}}`
	nested := strings.Repeat(`{"level":`, 100) + `"leaf"` + strings.Repeat("}", 100)
	for body, lines := range map[string]int{flat: 32001, rows: 1600 * 3, nested: 1} {
		p := ParseRequestBody("application/json", []byte(body))
		text := jsonFieldValue(p, "", "", true)
		if p.ParseError != "" || strings.Count(text, "\n")+1 != lines {
			t.Errorf("%.20s: error %q, %d lines, want %d", body, p.ParseError, strings.Count(text, "\n")+1, lines)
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
	// Far above what joining once per name needs.
	if got > 16<<20 {
		t.Errorf("allocated %d bytes", got)
	}
	if p := ParseRequestBody("application/x-www-form-urlencoded", []byte("a=&a=&b=1")); p.Form["a"] != "," || p.Form["b"] != "1" {
		t.Errorf("empty values: %q", p.Form)
	}
}
