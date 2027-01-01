package domain

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Client IP trust. On the inline proxy path every IP-keyed
// control (rate limits, L7 flood, block policy bans, geoblocking, IP
// reputation, per-path IP rules, login protection) keys on the address
// ClientIP returns. The socket is the client unless the TCP peer is a
// trusted proxy.

// MaxTrustedProxies caps proxy_config.trusted_proxies.
const MaxTrustedProxies = 64

// maxForwardedHops bounds the X-Forwarded-For walk. A chain with more hops
// to examine than this is not followed; the TCP peer is used instead.
const maxForwardedHops = 32

// maxForwardedHopLen is longer than any IP address with a port
// ("[ffff:…:255.255.255.255]:65535" is 54 bytes); longer hops are garbage.
const maxForwardedHopLen = 64

// defaultTrustedPeers applies when trust_forwarded is true and
// trusted_proxies is empty: loopback, RFC 1918 and RFC 4193.
var defaultTrustedPeers = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

// ClientIP returns the address WAF decisions treat as the client.
//
// The TCP peer is the client unless TrustForwarded is true and the peer is
// trusted: inside TrustedProxies or, when that list is empty, a loopback,
// RFC 1918 or RFC 4193 address. From a trusted peer:
//
//   - X-Forwarded-For - every header line, in arrival order, read as one
//     list - is walked from the right. Trusted hops are skipped; the first
//     untrusted hop is the client. When every hop is trusted, the peer is:
//     a trusted (loopback or private, with the empty-list default) address
//     is never taken from a header. Behind Docker or Kubernetes NAT every
//     client arrives from a private peer, so a header claiming 127.0.0.1
//     would otherwise pass as a local client.
//   - X-Real-IP is used only when X-Forwarded-For is absent, as a one-hop
//     list under the same rules. A proxy that only appends to
//     X-Forwarded-For passes a client's own X-Real-IP through untouched, so
//     it cannot outrank the walk.
//   - A hop or X-Real-IP that is not an IP address (a port is allowed), a
//     loopback address, an empty list element, or a walk longer than
//     maxForwardedHops falls back to the peer.
//
// The result is therefore either the peer or a header address outside the
// trusted set; only the peer may be treated as a local client.
//
// xff holds the X-Forwarded-For header lines in arrival order; xRealIP is
// the last X-Real-IP line, "" when absent.
func (pc *ProxyConfig) ClientIP(peer netip.Addr, xff []string, xRealIP string) netip.Addr {
	peer = peer.Unmap().WithZone("")
	if !pc.TrustsPeer(peer) {
		return peer
	}
	if hasForwardedFor(xff) {
		return pc.walkForwardedFor(peer, xff)
	}
	if strings.TrimSpace(xRealIP) != "" && !strings.ContainsRune(xRealIP, ',') {
		return pc.walkForwardedFor(peer, []string{xRealIP})
	}
	return peer
}

// TrustsPeer reports whether a TCP peer may supply forwarded headers.
func (pc *ProxyConfig) TrustsPeer(peer netip.Addr) bool {
	return pc.TrustForwarded && pc.trustsHop(peer.Unmap())
}

func (pc *ProxyConfig) trustsHop(a netip.Addr) bool {
	prefixes := defaultTrustedPeers
	if len(pc.TrustedProxies) > 0 {
		prefixes = pc.trusted
		if prefixes == nil {
			// Built without ParseProxyConfig (tests); compile on the fly.
			prefixes = compileTrustedProxies(pc.TrustedProxies)
		}
	}
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (pc *ProxyConfig) walkForwardedFor(peer netip.Addr, lines []string) netip.Addr {
	hops := 0
	for i := len(lines) - 1; i >= 0; i-- {
		rest := lines[i]
		if strings.TrimSpace(rest) == "" {
			continue // a blank header line carries no hop
		}
		for {
			hop, comma := rest, strings.LastIndexByte(rest, ',')
			if comma >= 0 {
				hop = rest[comma+1:]
			}
			hops++
			if hops > maxForwardedHops {
				return peer
			}
			a, ok := parseForwardedHop(hop)
			if !ok || a.IsLoopback() {
				return peer
			}
			if !pc.trustsHop(a) {
				return a
			}
			if comma < 0 {
				break
			}
			rest = rest[:comma]
		}
	}
	// Every hop was trusted: no header names an untrusted client.
	return peer
}

func hasForwardedFor(lines []string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			return true
		}
	}
	return false
}

// parseForwardedHop accepts "ip", "ip:port", "[ipv6]" and "[ipv6]:port".
// Zones and the unspecified address are rejected; v4-mapped IPv6 is unmapped.
func parseForwardedHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxForwardedHopLen {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		if ap, perr := netip.ParseAddrPort(s); perr == nil {
			a = ap.Addr()
		} else if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
			if a, err = netip.ParseAddr(s[1 : len(s)-1]); err != nil {
				return netip.Addr{}, false
			}
		} else {
			return netip.Addr{}, false
		}
	}
	if a.Zone() != "" {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		return netip.Addr{}, false
	}
	return a, true
}

// parseTrustedProxy reads one trusted_proxies entry: an IP address (a
// single-host prefix) or a CIDR. v4-mapped IPv6 prefixes become IPv4 ones,
// since peers are compared unmapped.
func parseTrustedProxy(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.IndexByte(s, '/') >= 0 {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return netip.Prefix{}, false
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

// Minimum trusted_proxies prefix lengths. Rejecting only /0 was bypassable
// with two halves (0.0.0.0/1 + 128.0.0.0/1 trust every IPv4 client); no real
// proxy fleet needs a range wider than a /8 or an IPv6 /16.
const (
	minTrustedPrefixV4 = 8
	minTrustedPrefixV6 = 16
)

func tooBroad(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < minTrustedPrefixV4
	}
	return p.Bits() < minTrustedPrefixV6
}

// compileTrustedProxies keeps the valid entries that are not too broad. The
// result is non-nil for a non-empty list, so an all-invalid list trusts
// nobody instead of falling back to the private-range default.
func compileTrustedProxies(list []string) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, ok := parseTrustedProxy(s); ok && !tooBroad(p) {
			out = append(out, p)
		}
	}
	return out
}

func validateTrustedProxies(list []string) error {
	if len(list) > MaxTrustedProxies {
		return fmt.Errorf("trusted_proxies: too many entries (max %d)", MaxTrustedProxies)
	}
	for i, s := range list {
		p, ok := parseTrustedProxy(s)
		if !ok {
			return fmt.Errorf("trusted_proxies[%d]: %q is not an IP address or CIDR", i, clipEntry(s))
		}
		if tooBroad(p) {
			return fmt.Errorf("trusted_proxies[%d]: %q is too broad (at least /%d for IPv4, /%d for IPv6); list the proxies' own addresses",
				i, clipEntry(s), minTrustedPrefixV4, minTrustedPrefixV6)
		}
	}
	return nil
}

func clipEntry(s string) string {
	const n = 64
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Proxy config warning codes. The control plane returns them as
// proxy_warnings with every app and agent route.
const (
	// ProxyWarnTrustedProxiesUnset: trust_forwarded is true and
	// trusted_proxies is empty, so any loopback or private peer can name
	// the client.
	ProxyWarnTrustedProxiesUnset = "TRUSTED_PROXIES_UNSET"
	// ProxyWarnTrustedProxiesIgnored: trusted_proxies is set but
	// trust_forwarded is off, so the list has no effect.
	ProxyWarnTrustedProxiesIgnored = "TRUSTED_PROXIES_IGNORED"
	// ProxyWarnChallengeSkipped: the challenge is on and skips local clients,
	// trust_forwarded is off, and requests arrive from a local address with
	// forwarded headers. It depends on traffic, so Warnings never returns it.
	ProxyWarnChallengeSkipped = "CHALLENGE_SKIPPED_BEHIND_PROXY"
	// ProxyWarnClientsShareAddress: trust_forwarded is off and requests arrive
	// through a proxy, so every client has its address. It depends on traffic
	// as well, and ProxyWarnChallengeSkipped stands in for it.
	ProxyWarnClientsShareAddress = "CLIENTS_SHARE_ONE_ADDRESS"
	// ProxyWarnCrawlersElsewhere: the app checks the address of search engines,
	// and on the host name that gets most of the requests that name one, all
	// come from outside its published ranges, so they still pass by name. It
	// depends on traffic as well.
	ProxyWarnCrawlersElsewhere = "CRAWLERS_FROM_OTHER_ADDRESSES"
	// ProxyWarnCrawlersChallenged: requests that name a search engine crawler
	// were challenged for coming from outside its published ranges, and that
	// crawler is not getting through from them. It depends on traffic as well.
	ProxyWarnCrawlersChallenged = "CRAWLERS_CHALLENGED_BY_ADDRESS"
	// ProxyWarnSettingsRefused: the agent did not take the newest settings of the app and runs the ones before.
	ProxyWarnSettingsRefused = "SETTINGS_REFUSED"
	// ProxyWarnAppNotServed: the agent did not take the settings of the app and has none before them.
	ProxyWarnAppNotServed = "APP_NOT_SERVED"
	// ProxyWarnPolicyNeedsNewerAgent: the agent ignores choices that the policy of the app holds.
	ProxyWarnPolicyNeedsNewerAgent = "POLICY_NEEDS_NEWER_AGENT"
)

// ProxyWarning is an advisory about a stored proxy config.
type ProxyWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Warnings lists what the dashboard should flag about this config.
func (pc *ProxyConfig) Warnings() []ProxyWarning {
	switch {
	case pc.TrustForwarded && len(pc.TrustedProxies) == 0:
		return []ProxyWarning{{
			Code:    ProxyWarnTrustedProxiesUnset,
			Message: "With no trusted proxies listed, only loopback and private peers are trusted: list yours, also a CDN or proxy with a public address. Behind Docker or Kubernetes NAT every client is private and can name its own IP.",
		}}
	case !pc.TrustForwarded && len(pc.TrustedProxies) > 0:
		return []ProxyWarning{{
			Code:    ProxyWarnTrustedProxiesIgnored,
			Message: "Trusted proxies are set but forwarded headers are not trusted, so the list has no effect.",
		}}
	}
	return nil
}

// ChoiceFieldExemption names effect.skip_semantic_in_target among the choices an older agent ignores.
const ChoiceFieldExemption = "an exemption for one field"

// PolicyNeedsNewerAgentWarning is the warning for an app whose agent ignores the named choices of its policy.
func PolicyNeedsNewerAgentWarning(choices []string) ProxyWarning {
	message := "The WAF agent of this application is older than 2.4.0 and does not apply these choices of its policy: " +
		strings.Join(choices, "; ") + "."
	if slices.Contains(choices, ChoiceFieldExemption) {
		message += " The exemption for a field is not applied: requests are still refused there."
	}
	return ProxyWarning{Code: ProxyWarnPolicyNeedsNewerAgent, Message: message + " Update the agent."}
}

// SettingsRefusedWarning is the warning for an app whose settings the agent refused, for the cause it gave. addressOnly:
// it applied all of them but the address to listen on.
func SettingsRefusedWarning(cause string, runsPrevious, addressOnly bool) ProxyWarning {
	if cause != "" {
		cause = " The agent says: " + cause + "."
	}
	if runsPrevious && addressOnly {
		return ProxyWarning{Code: ProxyWarnSettingsRefused, Message: "The WAF agent cannot listen on a new address of this application. If it listened on another one before, it is still open there. All other settings apply." + cause + " Free the address or choose another one."}
	}
	if runsPrevious {
		return ProxyWarning{Code: ProxyWarnSettingsRefused, Message: "The WAF agent refused the newest settings of this application and still runs the ones before. Later changes of this application wait too." + cause + " Correct the setting and save again."}
	}
	return ProxyWarning{Code: ProxyWarnAppNotServed, Message: "The WAF agent refused the settings of this application and does not serve it." + cause + " Correct the setting and save again."}
}

// ChallengeSkippedWarning is the warning with ProxyWarnChallengeSkipped.
func ChallengeSkippedWarning() ProxyWarning {
	return ProxyWarning{
		Code: ProxyWarnChallengeSkipped,
		Message: "Nobody is challenged. Requests arrive from a local or private address with forwarded headers, and forwarded headers are not trusted, so every client counts as local. All visitors also share one address for rate limits, lockouts and blocks. " +
			"Turn on Trust X-Forwarded-For and X-Real-IP and list the proxy under Trusted proxies.",
	}
}

// ClientsShareAddressWarning is the warning with ProxyWarnClientsShareAddress.
func ClientsShareAddressWarning() ProxyWarning {
	return ProxyWarning{
		Code: ProxyWarnClientsShareAddress,
		Message: "The last recorded requests carried forwarded headers, which are not trusted. If a proxy stands in front, all visitors count as its address, and a rate limit, a lockout or a block of it holds for everybody. " +
			"In that case turn on Trust X-Forwarded-For and X-Real-IP and list the proxy under Trusted proxies.",
	}
}

// listProxy is what a warning asks for about a proxy in front; trusted is trust_forwarded.
func listProxy(trusted bool) string {
	if trusted {
		return "list it under Trusted proxies"
	}
	return "turn on Trust X-Forwarded-For and X-Real-IP and list it under Trusted proxies"
}

// CrawlersElsewhereWarning is the warning with ProxyWarnCrawlersElsewhere, about one host name.
func CrawlersElsewhereWarning(host string, trusted bool) ProxyWarning {
	return ProxyWarning{
		Code: ProxyWarnCrawlersElsewhere,
		Message: fmt.Sprintf("Requests for %s that name a search engine crawler all come from outside the published addresses of that crawler, "+
			"so the address is not checked for this host name and they pass by name. "+
			"If a CDN or another proxy is in front, %s.", host, listProxy(trusted)),
	}
}

// CrawlersChallengedWarning is the warning with ProxyWarnCrawlersChallenged.
func CrawlersChallengedWarning(requests int, trusted bool) ProxyWarning {
	return ProxyWarning{
		Code: ProxyWarnCrawlersChallenged,
		Message: fmt.Sprintf("Requests that name a search engine crawler and were challenged in the last 24 hours "+
			"for coming from outside its published addresses: %d. No request from those addresses has followed. Some may be impostors. "+
			"If real crawlers reach this application through a CDN or another proxy, %s, "+
			"or have it pass on the visitor's Host. Otherwise turn off Check the address of search engines.", requests, listProxy(trusted)),
	}
}

// CrawlerRequest is a request of an app that named a search engine crawler. Challenged: it was challenged for
// coming from outside the crawler's addresses.
type CrawlerRequest struct {
	AppID, Host, Crawler, ClientIP string
	Challenged                     bool
	At                             time.Time
}

// ChallengedCrawler counts the requests of one app that named one crawler and were challenged in the last day
// for coming from outside its addresses, with the time of the last of them.
type ChallengedCrawler struct {
	AppID, Crawler string
	Requests       int
	Last           time.Time
}

// OpenCrawlerChallenges returns, by app, the number of challenged requests of the crawlers that sent no request
// from one of their published addresses after their last challenge. A crawler that does so gets through, and
// what was challenged under its name was somebody else.
func OpenCrawlerChallenges(challenged []ChallengedCrawler, requests []CrawlerRequest, ranges func(crawler string) []string) map[string]int {
	type name struct{ app, crawler string }
	open := map[name]ChallengedCrawler{}
	for _, c := range challenged {
		open[name{c.AppID, c.Crawler}] = c
	}
	published := crawlerAddresses(ranges)
	for _, r := range requests {
		c, ok := open[name{r.AppID, r.Crawler}]
		if !ok || r.At.Before(c.Last) {
			continue
		}
		if _, found := published(r.Crawler, r.ClientIP); found {
			delete(open, name{r.AppID, r.Crawler})
		}
	}
	out := map[string]int{}
	for _, c := range open {
		out[c.AppID] += c.Requests
	}
	return out
}

// crawlerAddresses says of an address whether it can be checked against the ranges of a crawler, which takes a
// range of its family, and whether one of them holds it.
func crawlerAddresses(ranges func(crawler string) []string) func(crawler, ip string) (checkable, found bool) {
	prefixes := map[string][]netip.Prefix{}
	return func(crawler, ip string) (checkable, found bool) {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return false, false
		}
		addr = addr.Unmap()
		known, loaded := prefixes[crawler]
		if !loaded {
			for _, cidr := range ranges(crawler) {
				if p, err := netip.ParsePrefix(cidr); err == nil {
					known = append(known, p)
				}
			}
			prefixes[crawler] = known
		}
		for _, p := range known {
			if p.Addr().Is4() == addr.Is4() {
				checkable, found = true, found || p.Contains(addr)
			}
		}
		return checkable, found
	}
}

// SightingHost is the form of a Host under which an agent keeps a crawler sighting: lower case, without port
// and final dot. "" for what is no host name or address.
func SightingHost(host string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && strings.Trim(host[i+1:], "0123456789") == "" {
		host = host[:i]
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	allowed := "abcdefghijklmnopqrstuvwxyz0123456789-._"
	name := host
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		allowed, name = "abcdef0123456789:.", host[1:len(host)-1]
	}
	if name == "" || len(host) > 253 || strings.Trim(name, allowed) != "" {
		return ""
	}
	return host
}

// CrawlersFromElsewhere returns, by app, the host name that gets most of its crawler requests, when those all
// come from outside the ranges of their crawler and none was challenged for it: the agent checks each host name
// on its own, so there they pass by name. Other host names are left out, as anybody can point one at an app. A
// request whose address family has no range is left out: the agent cannot check it either.
func CrawlersFromElsewhere(requests []CrawlerRequest, ranges func(crawler string) []string) map[string]string {
	type name struct{ app, host string }
	address := crawlerAddresses(ranges)
	seen := map[name]int{}
	checked := map[name]bool{}
	for _, r := range requests {
		at := name{r.AppID, SightingHost(r.Host)}
		checkable, found := address(r.Crawler, r.ClientIP)
		if !checkable || at.host == "" {
			continue
		}
		seen[at]++
		if found || r.Challenged {
			checked[at] = true
		}
	}
	most := map[string]string{}
	for at, n := range seen {
		best, ok := most[at.app]
		if b := seen[name{at.app, best}]; !ok || n > b || n == b && at.host < best {
			most[at.app] = at.host
		}
	}
	for app, host := range most {
		if checked[name{app, host}] {
			delete(most, app)
		}
	}
	return most
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// IsLocalPeer says whether a WAF agent treats a TCP peer as a local client: a
// non-routable IPv4 address.
func IsLocalPeer(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Is4() &&
		(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || sharedAddressSpace.Contains(a))
}

// ProxyConfigWarnings parses a stored proxy_config and returns its warnings.
// An unparseable config yields none (the agent rejects it on its own).
func ProxyConfigWarnings(raw []byte) []ProxyWarning {
	pc, err := ParseProxyConfig(raw)
	if err != nil {
		return nil
	}
	return pc.Warnings()
}
