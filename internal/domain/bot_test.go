package domain

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestValidRequestID(t *testing.T) {
	for id, want := range map[string]bool{"aZ09aZ09aZ": true, "": false, "abcdefghi": false, "abcdefghijk": false,
		"abcde-ghij": false, "abcdefghié": false} {
		if got := ValidRequestID(id); got != want {
			t.Errorf("ValidRequestID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestCountedBotSigns(t *testing.T) {
	got := CountedBotSigns("hdr.hints,id.attack_tool:100,tls.tool:0:curl:t13d,volume:40,check.webdriver")
	if want := []string{"id.attack_tool", "volume"}; !slices.Equal(got, want) {
		t.Errorf("counted %v, want %v", got, want)
	}
	if got := CountedBotSigns("tls.tool:50:curl:t13d,"); !slices.Equal(got, []string{"tls.tool"}) {
		t.Errorf("counted %v", got)
	}
}

func TestValidateBotExempt(t *testing.T) {
	const until = "2026-01-02T03:04:05Z"
	good := []BotExempt{{"203.0.113.7", until}, {"2001:db8::/48", "2000-01-01T00:00:00Z"}, {"10.0.0.0/8", until}}
	if err := ValidateBotExempt(good); err != nil {
		t.Fatal(err)
	}
	if err := ValidateBotExempt(slices.Repeat(good[:1], MaxBotExempt)); err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string][]BotExempt{
		"51 entries":   slices.Repeat(good[:1], MaxBotExempt+1),
		"every v4":     {{"0.0.0.0/0", until}},
		"every v6":     {{"::/0", until}},
		"half of v4":   {{"128.0.0.0/1", until}},
		"wider than 8": {{"10.0.0.0/7", until}},
		"space":        {{" 203.0.113.7", until}},
		"zone":         {{"fe80::1%eth0", until}},
		"name":         {{"example.com", until}},
		"offset":       {{"203.0.113.7", "2026-01-02T03:04:05+07:00"}},
		"fraction":     {{"203.0.113.7", "2026-01-02T03:04:05.5Z"}},
		"no end":       {{"203.0.113.7", ""}},
		"second entry": {good[0], {"x", until}},
	} {
		if ValidateBotExempt(list) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckBotExemptWrite(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(botExemptTime) }
	doc := func(list ...BotExempt) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"bot_exempt": list, "unknown_key": 1})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	stored := doc(BotExempt{"10.0.0.0/8", at(72 * time.Hour)})
	for name, ok := range map[BotExempt]bool{
		{"203.0.113.7", at(24*time.Hour + 4*time.Minute)}: true,
		{"203.0.113.7", at(24*time.Hour + 6*time.Minute)}: false,
		{"203.0.113.0/24", at(time.Hour)}:                 true,
		{"203.0.112.0/23", at(time.Hour)}:                 false,
		{"2001:db8:0:100::/56", at(time.Hour)}:            true,
		{"2001:db8::/55", at(time.Hour)}:                  false,
		{"10.0.0.0/8", at(72 * time.Hour)}:                true, // stored as it is
		{"10.0.0.0/8", at(time.Hour)}:                     false,
	} {
		if _, err := CheckBotExemptWrite(doc(name), stored, now); (err == nil) != ok {
			t.Errorf("%v: %v", name, err)
		}
	}

	one := doc(BotExempt{"203.0.113.7", at(time.Hour)})
	if got, err := CheckBotExemptWrite(one, nil, now); err != nil || string(got) != string(one) {
		t.Fatalf("an accepted document changed: %s %v", got, err)
	}
	got, err := CheckBotExemptWrite(doc(BotExempt{"203.0.113.7", at(time.Hour)}, BotExempt{"198.51.100.1", at(time.Hour)},
		BotExempt{"203.0.113.7/32", at(2 * time.Hour)}), nil, now)
	want := doc(BotExempt{"203.0.113.7/32", at(2 * time.Hour)}, BotExempt{"198.51.100.1", at(time.Hour)})
	if err != nil || string(got) != string(want) {
		t.Fatalf("one network twice: %s %v", got, err)
	}
}

func TestAddBotExempt(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(botExemptTime) }
	list := []BotExempt{{"198.51.100.1", at(-time.Second)}, {"203.0.113.7", at(time.Hour)}, {"198.51.100.2", at(time.Hour)}}
	out, added := AddBotExempt(list, netip.MustParseAddr("::ffff:203.0.113.7"), now)
	want := []BotExempt{{"198.51.100.2", at(time.Hour)}, {"203.0.113.7", at(BotExemptFor)}}
	if added != want[1] || !slices.Equal(out, want) {
		t.Fatalf("added %v, list %v", added, out)
	}
	if list[0].Network != "198.51.100.1" || len(list) != 3 {
		t.Fatalf("the input changed: %v", list)
	}

	// An IPv6 visitor is let in as the /64, which replaces an entry of the same network.
	v6, added := AddBotExempt([]BotExempt{{"2001:db8:1:2::/64", at(time.Hour)}}, netip.MustParseAddr("2001:db8:1:2:abcd::7"), now)
	if added.Network != "2001:db8:1:2::/64" || len(v6) != 1 {
		t.Fatalf("v6 %v %v", added, v6)
	}

	// Entry 51: the one that ends first makes room, wherever it is in the list.
	full := []BotExempt{}
	for i := range MaxBotExempt {
		full = append(full, BotExempt{fmt.Sprintf("10.0.0.%d", i), at(time.Hour)})
	}
	full[30].Until = at(time.Minute)
	out, added = AddBotExempt(full, netip.MustParseAddr("192.0.2.1"), now)
	if len(out) != MaxBotExempt || out[MaxBotExempt-1] != added ||
		slices.ContainsFunc(out, func(e BotExempt) bool { return e.Network == "10.0.0.30" }) {
		t.Fatalf("%d entries, %v", len(out), out)
	}
}

func TestBotSignsAndPrograms(t *testing.T) {
	names, tool := BotSigns("id.attack_tool:100,tls.tool:50:curl:t13d,,check.not_shown")
	if tool != "curl" || !slices.Equal(names, []string{"id.attack_tool", "tls.tool", "check.not_shown"}) {
		t.Fatalf("names %v tool %q", names, tool)
	}
	const google = "Mozilla/5.0 (compatible; googlebot/2.1)"
	if got := SearchEngine(google, "hdr.no_metadata:25"); got != "Googlebot" {
		t.Fatalf("engine %q", got)
	}
	if got := SearchEngine(google, "id.false_bot:100"); got != "" {
		t.Fatalf("a false crawler is named %q", got)
	}
	if BotProgramKey(google, "192.0.2.1", "") != BotProgramKey(google, "192.0.2.2", "") {
		t.Fatal("one notice for a search engine at any address")
	}
	a, b := BotProgramKey("curl/8", "192.0.2.1", ""), BotProgramKey("curl/8", "192.0.2.2", "")
	if a == b || len(a) != 32 || BotProgramKey("curl/8 ", "192.0.2.1", "") == a {
		t.Fatalf("keys %q %q", a, b)
	}
	if w := BotProgramsWarning(3); w.Code != ProxyWarnBotPrograms || !strings.Contains(w.Message, "3 programs") {
		t.Fatalf("warning %+v", w)
	}
}
