package application

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBoundDownReason(t *testing.T) {
	read := func(raw json.RawMessage) (out struct {
		Running  bool     `json:"running"`
		Reason   *string  `json:"down_reason"`
		Next     string   `json:"next_retry_at"`
		Warnings []string `json:"coverage_warnings"`
	}) {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	long := "attach XDP:\n\t" + strings.Repeat("é", 2*maxDownReason)
	in, _ := json.Marshal(map[string]any{"running": false, "down_reason": long, "next_retry_at": "2026-10-19T08:15:42Z",
		"coverage_warnings": []string{"kernel firewall is not running: " + long + "; next try at 2026-10-19T08:15:42Z"}})
	got := read(boundDownReason(in))
	short := *got.Reason
	if !strings.HasPrefix(short, "attach XDP: é") || !strings.HasSuffix(short, "é...") || len([]rune(short)) != maxDownReason+3 {
		t.Fatalf("reason: %d %q", len([]rune(short)), short)
	}
	if got.Next != "2026-10-19T08:15:42Z" || got.Running ||
		len(got.Warnings) != 1 || got.Warnings[0] != "kernel firewall is not running: "+short+"; next try at 2026-10-19T08:15:42Z" {
		t.Fatalf("other fields: %+v", got)
	}

	for _, same := range []string{`{"running":true}`, `{"running":false,"down_reason":"attach XDP: busy"}`, `not json`} {
		if out := string(boundDownReason(json.RawMessage(same))); out != same {
			t.Fatalf("%s became %s", same, out)
		}
	}
	if got := read(boundDownReason(json.RawMessage(`{"running":false,"down_reason":{"a":1}}`))); got.Reason != nil {
		t.Fatalf("a reason that is not text: %q", *got.Reason)
	}
}
