package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the control plane keeps and shows of the bot score of the WAF agents (docs/agent-protocol.md).

// ValidRequestID reports whether id has the form of the request ID an agent puts on its pages: 10 ASCII
// letters and digits.
func ValidRequestID(id string) bool {
	return len(id) == 10 && !strings.ContainsFunc(id, func(c rune) bool {
		return (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z')
	})
}

// BotExempt is one entry of proxy_config.bot_exempt: the bot score neither checks nor refuses the network
// until that time.
type BotExempt struct {
	Network string `json:"network"`
	Until   string `json:"until"`
}

const (
	// MaxBotExempt is the most entries of proxy_config.bot_exempt.
	MaxBotExempt = 50
	// BotExemptFor is how long "this was a real visitor" lets an address in.
	BotExemptFor = 24 * time.Hour

	botExemptTime = "2006-01-02T15:04:05Z"

	// The limits of an entry that a write adds or changes; the slack is for the clock of the client.
	botExemptMinV4, botExemptMinV6 = 24, 56
	botExemptSlack                 = 5 * time.Minute
)

// samePrefix reports whether two entries name one network.
func samePrefix(a, b string) bool {
	p, ok := parseTrustedProxy(a)
	q, also := parseTrustedProxy(b)
	return ok && also && p.Masked() == q.Masked()
}

// ends returns when e stops; ok is false for a time the agent cannot read.
func (e BotExempt) ends() (time.Time, bool) {
	t, err := time.Parse(botExemptTime, e.Until)
	return t, err == nil && len(e.Until) == len(botExemptTime)
}

// ValidateBotExempt checks a list as a write sends it. An entry that has ended is valid, because a client
// sends the stored list back.
func ValidateBotExempt(list []BotExempt) error {
	if len(list) > MaxBotExempt {
		return fmt.Errorf("bot_exempt has %d entries, the most is %d", len(list), MaxBotExempt)
	}
	for i, e := range list {
		prefix, ok := parseTrustedProxy(e.Network)
		if !ok || e.Network != strings.TrimSpace(e.Network) {
			return fmt.Errorf("bot_exempt[%d].network must be an IP address or a CIDR", i)
		}
		if tooBroad(prefix) {
			return fmt.Errorf("bot_exempt[%d].network is too broad (at least /%d for IPv4, /%d for IPv6)",
				i, minTrustedPrefixV4, minTrustedPrefixV6)
		}
		if _, ok := e.ends(); !ok {
			return fmt.Errorf("bot_exempt[%d].until must be a time as YYYY-MM-DDTHH:MM:SSZ", i)
		}
	}
	return nil
}

// CheckBotExemptWrite checks the bot_exempt that a write of proxy_config sends against the stored document. An
// entry that the stored list does not hold ends within BotExemptFor and covers at most a /24 or /56; a stored
// one may stay. It returns sent, or sent with the entries of one network made into one with the later end.
func CheckBotExemptWrite(sent, stored json.RawMessage, now time.Time) (json.RawMessage, error) {
	next, err := ParseProxyConfig(sent)
	if err != nil || len(next.BotExempt) == 0 {
		return sent, err
	}
	// A stored document that does not parse holds no entry to keep.
	old, _ := ParseProxyConfig(stored)
	latest := now.Add(BotExemptFor + botExemptSlack)
	merged := []BotExempt{}
	for i, e := range next.BotExempt {
		if !slices.Contains(old.BotExempt, e) {
			if prefix, ok := parseTrustedProxy(e.Network); ok {
				minimum := botExemptMinV4
				if !prefix.Addr().Is4() {
					minimum = botExemptMinV6
				}
				if prefix.Bits() < minimum {
					return nil, fmt.Errorf("bot_exempt[%d].network is too broad (at least /%d for IPv4, /%d for IPv6)",
						i, botExemptMinV4, botExemptMinV6)
				}
			}
			if t, ok := e.ends(); ok && t.After(latest) {
				return nil, fmt.Errorf("bot_exempt[%d].until is more than 24 hours ahead", i)
			}
		}
		same := slices.IndexFunc(merged, func(m BotExempt) bool { return samePrefix(m.Network, e.Network) })
		if same < 0 {
			merged = append(merged, e)
		} else if e.Until > merged[same].Until { // the fixed time format sorts as text
			merged[same] = e
		}
	}
	if len(merged) == len(next.BotExempt) {
		return sent, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(sent, &doc); err != nil {
		return nil, err
	}
	if doc["bot_exempt"], err = json.Marshal(merged); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

// ActiveBotExempt returns the entries that have not ended at now. It does not change list.
func ActiveBotExempt(list []BotExempt, now time.Time) []BotExempt {
	out := []BotExempt{}
	for _, e := range list {
		if t, ok := e.ends(); ok && t.After(now) {
			out = append(out, e)
		}
	}
	return out
}

// AddBotExempt returns list with addr let in until now+BotExemptFor, an IPv6 address as its /64, which one
// visitor changes addresses within. Entries that have ended and an earlier entry of the network are left out,
// and when the list is full the entry that ends first makes room.
func AddBotExempt(list []BotExempt, addr netip.Addr, now time.Time) (out []BotExempt, added BotExempt) {
	addr = addr.Unmap().WithZone("")
	added = BotExempt{Network: addr.String(), Until: now.Add(BotExemptFor).UTC().Format(botExemptTime)}
	if addr.Is6() {
		added.Network = netip.PrefixFrom(addr, 64).Masked().String()
	}
	out = slices.DeleteFunc(ActiveBotExempt(list, now), func(e BotExempt) bool { return samePrefix(e.Network, added.Network) })
	for len(out) >= MaxBotExempt {
		// The fixed time format sorts as text.
		first := slices.IndexFunc(out, func(e BotExempt) bool {
			return !slices.ContainsFunc(out, func(o BotExempt) bool { return o.Until < e.Until })
		})
		out = slices.Delete(out, first, first+1)
	}
	return append(out, added), added
}

// searchEngines are the crawler names whose refusal the application list names once for each engine.
var searchEngines = []string{"Googlebot", "bingbot", "Applebot", "DuckDuckBot", "YandexBot", "Baiduspider", "Slurp"}

// BotSigns splits the bot_signs text of a decision into sign names, and returns the tool of a tls.tool sign.
func BotSigns(signs string) (names []string, tool string) {
	for item := range strings.SplitSeq(signs, ",") {
		parts := strings.Split(item, ":")
		if parts[0] == "" {
			continue
		}
		names = append(names, parts[0])
		if parts[0] == "tls.tool" && len(parts) > 2 {
			tool = parts[2]
		}
	}
	return names, tool
}

// CountedBotSigns returns the names of the signs of bot_signs that came with points. A sign that only records
// has none.
func CountedBotSigns(signs string) []string {
	var names []string
	for item := range strings.SplitSeq(signs, ",") {
		name, rest, _ := strings.Cut(item, ":")
		points, _, _ := strings.Cut(rest, ":")
		if n, err := strconv.Atoi(points); err == nil && n > 0 {
			names = append(names, name)
		}
	}
	return names
}

// SearchEngine returns the search engine that userAgent names, or "". A client that the agent found to be a
// false crawler names none.
func SearchEngine(userAgent, signs string) string {
	if names, _ := BotSigns(signs); slices.Contains(names, "id.false_bot") {
		return ""
	}
	lower := strings.ToLower(userAgent)
	for _, name := range searchEngines {
		if strings.Contains(lower, strings.ToLower(name)) {
			return name
		}
	}
	return ""
}

// BotProgramKey is what the notice remembers of a refused program: the search engine it says it is, else its
// User-Agent and address.
func BotProgramKey(userAgent, address, signs string) string {
	if engine := SearchEngine(userAgent, signs); engine != "" {
		return "engine:" + engine
	}
	sum := sha256.Sum256([]byte(userAgent + "\x00" + address))
	return hex.EncodeToString(sum[:16])
}

// Warning codes of the bad bot protection.
const (
	// ProxyWarnBotPrograms: the score refused programs that no member has looked at.
	ProxyWarnBotPrograms = "BOT_PROGRAMS_REFUSED"
	// ProxyWarnBotSearchEngine: the score refused a request that names a search engine, and no member has
	// looked at it.
	ProxyWarnBotSearchEngine = "BOT_SEARCH_ENGINE_REFUSED"
)

// BotProgramsWarning is the warning for n refused programs that no member has looked at.
func BotProgramsWarning(n int) ProxyWarning {
	what := "a program"
	if n > 1 {
		what = fmt.Sprintf("%d programs", n)
	}
	return ProxyWarning{Code: ProxyWarnBotPrograms, Message: "Bad bot protection refused " + what +
		" that nobody has looked at yet. Open Bad bots on the application page."}
}

// BotSearchEngineWarning is the warning for a refused request that names the search engine.
func BotSearchEngineWarning(engine string) ProxyWarning {
	return ProxyWarning{Code: ProxyWarnBotSearchEngine, Message: "Bad bot protection refused a request that says it is " + engine +
		". If that is the search engine itself, add it as a good bot. Open Bad bots on the application page."}
}
