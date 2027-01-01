package domain

import (
	"encoding/json"
	"os"
	"testing"
)

// TestRedactSharedCases runs testdata/redact_cases.json. The agent keeps the same file, so that both
// store the same text for a request.
func TestRedactSharedCases(t *testing.T) {
	data, err := os.ReadFile("testdata/redact_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var table map[string][][]string
	if err := json.Unmarshal(data, &table); err != nil || len(table["body"]) == 0 || len(table["query"]) == 0 {
		t.Fatalf("empty table, %v", err)
	}
	none := MatchEvidence{}
	for _, c := range table["body"] {
		contentType, body, want := c[0], c[1], c[2]
		// A second pass changes nothing: the control plane redacts what an agent already has.
		for _, in := range []string{body, want} {
			if got := RedactDecisionBody(in, contentType, none); got != want {
				t.Errorf("%s: %q = %q, want %q", contentType, in, got, want)
			}
		}
	}
	for _, c := range table["query"] {
		for _, in := range c {
			if got := RedactDecisionQuery(in, none); got != c[1] {
				t.Errorf("query %q = %q, want %q", in, got, c[1])
			}
		}
	}
}
