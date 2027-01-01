// The "bot_protection.good_bots" list of rules_json: programs the customer lets through the bot score,
// the browser check and, where chosen, the rate limits. The WAF agent applies it.

package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// GoodBot is one entry of bot_protection.good_bots. A request is that program when everything the entry
// names holds. Engines, upload scan, path blocks, access and custom rules, body limits, login protection
// and IP reputation blocks apply to it all the same.
type GoodBot struct {
	ID   string `json:"id"`
	Name string `json:"name"` // what decisions record as good_bot
	// Known is the id of a GoodBotCatalog entry: its published addresses are the proof.
	Known     string         `json:"known,omitempty"`
	UserAgent string         `json:"user_agent,omitempty"` // text the User-Agent holds, ASCII case ignored
	CIDRs     []string       `json:"cidrs,omitempty"`
	Header    *GoodBotHeader `json:"header,omitempty"`
	Skip      []string       `json:"skip"` // GoodBotSkip values
	// SkipPageLimits: an entry that is a name alone also skips the limits on pages.
	SkipPageLimits bool `json:"skip_page_limits,omitempty"`
}

// GoodBotHeader is a secret header: only the SHA-256 of its value is stored and sent.
type GoodBotHeader struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// What an entry of bot_protection.good_bots skips.
const (
	GoodBotSkipScore      = "score"
	GoodBotSkipChallenge  = "challenge"
	GoodBotSkipRateLimits = "rate_limits"
)

// NameOnly reports an entry that anybody can be: a User-Agent and no proof.
func (g GoodBot) NameOnly() bool { return g.Known == "" && len(g.CIDRs) == 0 && g.Header == nil }

// Limits a save puts on the list.
const (
	maxGoodBots         = 100
	maxGoodBotCIDRs     = 100
	maxGoodBotNameChars = 100
	minGoodBotUABytes   = 3
	maxGoodBotUABytes   = 200
	minGoodBotPrefix4   = 8
	minGoodBotPrefix6   = 16
)

// What current browsers send. A name alone that is part of one of these would be every visitor.
var browserUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
	"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36 EdgA/143.0.0.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0",
	"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
	"Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Safari/605.1.15",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.2 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1",
}

func partOfBrowserUserAgent(text string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc(browserUserAgents, func(ua string) bool { return strings.Contains(strings.ToLower(ua), text) })
}

var (
	goodBotID         = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	goodBotHeaderName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	goodBotSecretHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// checkGoodBots is the save check of bot_protection.good_bots.
func checkGoodBots(raw json.RawMessage) error {
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return errors.New("bot_protection.good_bots must be a list")
	}
	if len(entries) > maxGoodBots {
		return fmt.Errorf("bot_protection.good_bots: max %d entries allowed (got %d)", maxGoodBots, len(entries))
	}
	ids := map[string]bool{}
	for i, entry := range entries {
		at := fmt.Sprintf("bot_protection.good_bots[%d]", i)
		g, err := readGoodBot(at, entry)
		if err == nil {
			err = g.check(at)
		}
		if err != nil {
			return err
		}
		if ids[g.ID] {
			return fmt.Errorf("%s.id %q is used twice", at, g.ID)
		}
		ids[g.ID] = true
	}
	return nil
}

// readGoodBot decodes one entry and refuses a key it does not have.
func readGoodBot(at string, raw json.RawMessage) (GoodBot, error) {
	var g GoodBot
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return g, fmt.Errorf("%s must be an object", at)
	}
	if err := onlyKeys(at, obj, "id", "name", "known", "user_agent", "cidrs", "header", "skip", "skip_page_limits"); err != nil {
		return g, err
	}
	for _, k := range foldKeys(obj, "header") {
		var header map[string]json.RawMessage
		if json.Unmarshal(obj[k], &header) == nil {
			if err := onlyKeys(at+".header", header, "name", "sha256"); err != nil {
				return g, err
			}
		}
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		var wrong *json.UnmarshalTypeError
		if errors.As(err, &wrong) {
			return g, fmt.Errorf("%s.%s has the wrong type", at, wrong.Field)
		}
		return g, fmt.Errorf("%s: %w", at, err)
	}
	return g, nil
}

// onlyKeys refuses a key of obj that is none of known, naming it.
func onlyKeys(at string, obj map[string]json.RawMessage, known ...string) error {
	for _, k := range slices.Sorted(maps.Keys(obj)) {
		if !slices.ContainsFunc(known, func(name string) bool { return strings.EqualFold(name, k) }) {
			return fmt.Errorf("%s.%s is not a known key; remove it", at, shortKey(k))
		}
	}
	return nil
}

func (g GoodBot) check(at string) error {
	switch {
	case !goodBotID.MatchString(g.ID):
		return fmt.Errorf(`%s.id must be 1 to 64 of letters, digits, ".", "_" and "-"`, at)
	case strings.TrimSpace(g.Name) == "" || utf8.RuneCountInString(g.Name) > maxGoodBotNameChars || strings.ContainsFunc(g.Name, unicode.IsControl):
		return fmt.Errorf("%s.name must be 1 to %d characters", at, maxGoodBotNameChars)
	case g.Known != "":
		if _, ok := GoodBotListByID(g.Known); !ok {
			return fmt.Errorf("%s.known %q is not on the ready list", at, g.Known)
		}
		if g.UserAgent != "" || len(g.CIDRs) > 0 || g.Header != nil {
			return fmt.Errorf("%s.known takes no user_agent, cidrs or header; add an entry of your own", at)
		}
	case g.UserAgent == "" && len(g.CIDRs) == 0 && g.Header == nil:
		return fmt.Errorf("%s needs known, user_agent, cidrs or header", at)
	}
	if g.UserAgent != "" {
		if err := g.checkUserAgent(at); err != nil {
			return err
		}
	}
	if len(g.CIDRs) > maxGoodBotCIDRs {
		return fmt.Errorf("%s.cidrs: max %d entries allowed (got %d)", at, maxGoodBotCIDRs, len(g.CIDRs))
	}
	for i, c := range g.CIDRs {
		if !isAddressRange(c) {
			return fmt.Errorf("%s.cidrs[%d] must be an IP or a CIDR of /%d or narrower (IPv4) or /%d or narrower (IPv6), got %q", at, i, minGoodBotPrefix4, minGoodBotPrefix6, c)
		}
	}
	if h := g.Header; h != nil {
		// A name that decisions redact keeps the value out of the events of an agent that does not know the list.
		if !goodBotHeaderName.MatchString(h.Name) || !domain.IsSecretFieldName(h.Name) {
			return fmt.Errorf(`%s.header.name must be a header name that events hide, with "token" or "secret" in it (X-Bot-Token)`, at)
		}
		if !goodBotSecretHash.MatchString(h.SHA256) {
			return fmt.Errorf("%s.header.sha256 must be the SHA-256 of the secret as 64 lower-case hex digits", at)
		}
	}
	return g.checkSkip(at)
}

func (g GoodBot) checkUserAgent(at string) error {
	switch ua := g.UserAgent; {
	case ua != strings.TrimSpace(ua):
		return fmt.Errorf("%s.user_agent must not begin or end with a space", at)
	case len(ua) < minGoodBotUABytes || len(ua) > maxGoodBotUABytes || strings.ContainsFunc(ua, unicode.IsControl):
		return fmt.Errorf("%s.user_agent must be %d to %d bytes of text", at, minGoodBotUABytes, maxGoodBotUABytes)
	case g.NameOnly() && partOfBrowserUserAgent(ua):
		return fmt.Errorf("%s.user_agent %q is part of the User-Agent of ordinary browsers; add cidrs or header, or use text that only the program sends", at, ua)
	}
	return nil
}

func (g GoodBot) checkSkip(at string) error {
	if len(g.Skip) == 0 {
		return fmt.Errorf(`%s.skip must name at least one of "score", "challenge" and "rate_limits"`, at)
	}
	for _, s := range g.Skip {
		switch s {
		case GoodBotSkipScore, GoodBotSkipChallenge:
		case GoodBotSkipRateLimits:
			if g.NameOnly() {
				return fmt.Errorf(`%s.skip: "rate_limits" needs known, cidrs or header, because anybody can send a name`, at)
			}
		default:
			return fmt.Errorf(`%s.skip takes "score", "challenge" and "rate_limits", got %q`, at, s)
		}
	}
	switch {
	case g.SkipPageLimits && !g.NameOnly():
		return fmt.Errorf(`%s.skip_page_limits is only for an entry with a user_agent alone; "score" in skip covers it here`, at)
	case g.SkipPageLimits && !slices.Contains(g.Skip, GoodBotSkipScore):
		return fmt.Errorf(`%s.skip_page_limits needs "score" in skip`, at)
	}
	return nil
}

// isAddressRange reports an IP, or a CIDR no wider than minGoodBotPrefix4 or minGoodBotPrefix6. An IPv4
// address written as ::ffff: counts as IPv4.
func isAddressRange(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	addr, bits, least := p.Addr(), p.Bits(), minGoodBotPrefix6
	if addr.Is4In6() {
		addr, bits = addr.Unmap(), bits-96
	}
	if addr.Is4() {
		least = minGoodBotPrefix4
	}
	return bits >= least
}
