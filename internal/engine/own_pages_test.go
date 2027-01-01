package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// builtInPages is the text each template is filled with today.
func builtInPages(t *testing.T) map[string]string {
	t.Helper()
	var c ChallengeConfig
	fillDefaultHTML(&c)
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{}
	for key, v := range all {
		if text, ok := v.(string); ok && strings.HasPrefix(key, "custom_") {
			pages[key] = text
		}
	}
	return pages
}

func ownPagesOf(t *testing.T, pages map[string]string) []string {
	t.Helper()
	rules, err := json.Marshal(map[string]any{"challenge": pages})
	if err != nil {
		t.Fatal(err)
	}
	return OwnPages(rules)
}

// Every template has its fingerprints, and today's text is among them: a change to a built-in text must
// add its line and keep the old ones.
func TestShippedPagesHoldEveryBuiltInText(t *testing.T) {
	pages := builtInPages(t)
	if len(pages) != len(shippedPages) {
		t.Errorf("%d templates, %d with fingerprints", len(pages), len(shippedPages))
	}
	for key, text := range pages {
		sum := sha256.Sum256([]byte(strings.TrimSpace(text)))
		if !slices.Contains(shippedPages[key], hex.EncodeToString(sum[:])) {
			t.Errorf("%s: add %x to shippedPages and keep the lines there", key, sum)
		}
	}
}

func TestOwnPages(t *testing.T) {
	released, err := os.ReadFile("testdata/js_challenge_v2.3.0.html")
	if err != nil {
		t.Fatal(err)
	}
	today := builtInPages(t)
	if string(released) == today["custom_js_challenge_html"] {
		t.Fatal("the released page is today's: this test no longer covers an older text")
	}
	empty := map[string]string{}
	for key := range today {
		empty[key] = ""
	}
	padded := map[string]string{"custom_js_challenge_html": "\r\n  " + string(released) + "\n\n"}
	for name, pages := range map[string]map[string]string{
		"empty": empty, "today": today, "v2.3.0 with blanks at the ends": padded,
	} {
		if got := ownPagesOf(t, pages); got == nil || len(got) != 0 {
			t.Errorf("%s: own pages %#v, want none", name, got)
		}
	}
	changed := map[string]string{}
	var want []string
	for key, text := range today {
		changed[key] = strings.Replace(text, "a", "b", 1)
		want = append(want, key)
	}
	slices.Sort(want)
	if got := ownPagesOf(t, changed); !slices.Equal(got, want) {
		t.Errorf("one changed letter in each: %v, want %v", got, want)
	}
	// A text of one template is not the built-in text of another.
	if got := ownPagesOf(t, map[string]string{"custom_block_html": string(released)}); !slices.Equal(got, []string{"custom_block_html"}) {
		t.Errorf("the check page as block page: %v", got)
	}
	if got := OwnPages([]byte(`{}`)); got == nil || len(got) != 0 {
		t.Errorf("no challenge block: %#v", got)
	}
}
