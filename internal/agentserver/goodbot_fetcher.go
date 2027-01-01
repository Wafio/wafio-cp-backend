// goodbot_fetcher.go: fetches official good-bot IP ranges on behalf of connected
// WAF agents: those of Googlebot and Bingbot, and the ready lists of
// engine.GoodBotCatalog. The control plane runs this so agents that have no
// outbound internet access still receive up-to-date bot IP ranges via the gRPC
// bundle.
package agentserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// goodBotEndpoint is an official bot IP range JSON endpoint.
type goodBotEndpoint struct {
	name string
	url  string
}

var goodBotEndpoints = []goodBotEndpoint{
	{name: "Googlebot", url: "https://developers.google.com/search/apis/ipranges/googlebot.json"},
	{name: "Bingbot", url: "https://www.bing.com/toolbox/bingbot.json"},
}

// botPrefixJSON is the shared JSON schema used by Google and Bing.
type botPrefixJSON struct {
	Prefixes []struct {
		IPv4Prefix string `json:"ipv4Prefix"`
		IPv6Prefix string `json:"ipv6Prefix"`
	} `json:"prefixes"`
}

// GoodBotFetcher periodically fetches official good-bot IP CIDR ranges and
// makes them available for inclusion in WAF agent bundles.
type GoodBotFetcher struct {
	mu    sync.RWMutex
	cidrs []string // IPv4 of every crawler
	// byName holds the IPv4 and IPv6 CIDRs of each crawler, by the name of its endpoint.
	byName     map[string][]string
	httpClient *http.Client
	fetched    atomic.Bool
	changed    func() // called after a refresh that changed a list
}

// NewServerWithGoodBots is NewServer with the Googlebot and Bingbot ranges fetched until ctx ends: they go into
// each bundle and to CrawlerRanges, and a changed list is pushed to every WAF agent. With a repository it also
// keeps the ready lists of the good bots there.
func NewServerWithGoodBots(ctx context.Context, repo *repository.Repository, broker *DecisionBroker) *Server {
	fetcher := NewGoodBotFetcher()
	s := NewServer(repo, NewProjectBundleLoaderWithGoodBot(repo, fetcher), broker)
	s.CrawlerCIDRs = fetcher.CrawlerCIDRs
	fetcher.Start(ctx, s.PushBundleToAll)
	if repo != nil {
		go newReadyLists(repo.WAF, func(project string) { go s.PushBundleToProject(project) }).loop(ctx)
	}
	return s
}

// NewGoodBotFetcher creates a fetcher. Start makes it fetch.
func NewGoodBotFetcher() *GoodBotFetcher {
	return &GoodBotFetcher{
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// Start fetches now and every 24 hours until ctx ends, and calls changed after a fetch that changed a list.
func (f *GoodBotFetcher) Start(ctx context.Context, changed func()) {
	f.changed = changed
	go f.loop(ctx)
}

// GetCIDRs returns the most recent set of good-bot IPv4 CIDRs, or nil if no
// successful fetch has occurred yet.
func (f *GoodBotFetcher) GetCIDRs() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if len(f.cidrs) == 0 {
		return nil
	}
	out := make([]string, len(f.cidrs))
	copy(out, f.cidrs)
	return out
}

// CrawlerCIDRs returns the IPv4 and IPv6 CIDRs last fetched for the crawler of that name, or nil. A
// failed fetch keeps them.
func (f *GoodBotFetcher) CrawlerCIDRs(name string) []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Clone(f.byName[name])
}

func (f *GoodBotFetcher) loop(ctx context.Context) {
	f.refresh()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.refresh()
		}
	}
}

func (f *GoodBotFetcher) refresh() {
	// Recovered per refresh so the loop survives to the next tick.
	defer recoverPanic("goodbot-refresh")
	var all []string
	byName := map[string][]string{}
	for _, ep := range goodBotEndpoints {
		cidrs, err := f.fetchEndpoint(ep)
		if err != nil {
			log.Printf("[goodbot-fetcher] %s: %v", ep.name, err)
			continue
		}
		v4 := slices.DeleteFunc(slices.Clone(cidrs), func(c string) bool { return strings.Contains(c, ":") })
		log.Printf("[goodbot-fetcher] %s: %d IPv4 CIDRs fetched, %d IPv6", ep.name, len(v4), len(cidrs)-len(v4))
		if len(cidrs) > 0 {
			byName[ep.name] = cidrs
		}
		all = append(all, v4...)
	}
	f.mu.Lock()
	if f.byName == nil {
		f.byName = map[string][]string{}
	}
	changed := false
	for name, cidrs := range byName {
		changed = changed || !slices.Equal(f.byName[name], cidrs)
	}
	maps.Copy(f.byName, byName)
	if len(all) > 0 {
		changed = changed || !slices.Equal(f.cidrs, all)
		f.cidrs = all
	}
	f.mu.Unlock()
	if len(all) > 0 {
		f.fetched.Store(true)
	}
	if changed && f.changed != nil {
		f.changed()
	}
}

func (f *GoodBotFetcher) fetchEndpoint(ep goodBotEndpoint) ([]string, error) {
	resp, err := f.httpClient.Get(ep.url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var parsed botPrefixJSON
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}
	cidrs := make([]string, 0, len(parsed.Prefixes))
	for _, p := range parsed.Prefixes {
		for _, prefix := range []string{p.IPv4Prefix, p.IPv6Prefix} {
			if prefix != "" {
				cidrs = append(cidrs, prefix)
			}
		}
	}
	return cidrs, nil
}

// The ready lists: the addresses of every list a policy names, and of the search engines, are fetched
// every readyListAge and stored for the bundles. A list that cannot be fetched stays as stored, and the
// bundles name it as stale after readyListStale.
const (
	readyListAge   = 6 * time.Hour
	readyListRetry = 15 * time.Minute // for a list that was never fetched
	readyListTick  = time.Minute      // how soon a list that a save named for the first time is fetched
	readyListStale = 48 * time.Hour   // good_bot_ranges_stale in the bundle
	readyListWarn  = 7 * 24 * time.Hour

	readyAnswerTimeout = 10 * time.Second
	maxReadyAnswer     = 2 << 20
	maxReadyPrefixes   = 5000
	maxReadyIPv4       = 1_000_000
	minReadyIPv4Bits   = 14 // openai_user publishes a /16
	minReadyIPv6Bits   = 32
)

// globalIPv6 and notPublic bound what a published list may hold: an address a neighbour can have would let
// that neighbour pass as the program.
var (
	globalIPv6 = netip.MustParsePrefix("2000::/3")
	notPublic  = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
	}
)

// Tests point these at a server of their own: no test asks an operator.
var (
	readyListByID  = engine.GoodBotListByID
	readyTransport http.RoundTripper
)

var searchEngineLists = []string{"google", "bing", "apple", "duckduckgo"}

type readyLists struct {
	repo   *repository.WAFRepo
	client *http.Client
	list   func(id string) (engine.GoodBotList, bool)
	push   func(projectID string)
	seen   map[string]time.Time // when each stored list had changed at the last push
}

func newReadyLists(repo *repository.WAFRepo, push func(projectID string)) *readyLists {
	return &readyLists{repo: repo, push: push, list: readyListByID,
		client: &http.Client{Timeout: readyAnswerTimeout, Transport: readyTransport, CheckRedirect: sameHostRedirect}}
}

// sameHostRedirect follows a redirect only to the same host over HTTPS.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host || len(via) > 5 {
		return fmt.Errorf("redirect to %s://%s refused", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

func (l *readyLists) loop(ctx context.Context) {
	ticker := time.NewTicker(readyListTick)
	defer ticker.Stop()
	for {
		l.pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pass fetches what is due, unless another control plane is at it, and pushes the bundles of what changed.
func (l *readyLists) pass(ctx context.Context) {
	defer recoverPanic("goodbot-lists")
	if err := l.refresh(ctx); err != nil && ctx.Err() == nil {
		log.Printf("[goodbot-fetcher] ready lists: %v", err)
	}
	if err := l.pushChanged(ctx); err != nil && ctx.Err() == nil {
		log.Printf("[goodbot-fetcher] ready lists: %v", err)
	}
}

// pushChanged sends the bundles of the projects that name a list which changed since the last push,
// whichever control plane stored it.
func (l *readyLists) pushChanged(ctx context.Context) error {
	at, err := l.repo.GoodBotListChanges(ctx)
	if err != nil {
		return err
	}
	var changed []string
	for id, t := range at {
		if !t.Equal(l.seen[id]) {
			changed = append(changed, id)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	projects, err := l.repo.GoodBotProjects(ctx, changed)
	if err != nil {
		return err
	}
	l.seen = at
	for _, project := range projects {
		l.push(project)
	}
	return nil
}

func (l *readyLists) refresh(ctx context.Context) error {
	release, ok, err := l.repo.TryGoodBotLock(ctx)
	if err != nil || !ok {
		return err
	}
	defer release()
	ids, err := l.repo.KnownGoodBots(ctx)
	if err != nil {
		return err
	}
	ids = append(ids, searchEngineLists...)
	slices.Sort(ids)
	due, err := l.repo.DueGoodBotLists(ctx, slices.Compact(ids), readyListAge, readyListRetry)
	if err != nil {
		return err
	}
	for _, id := range due {
		list, ok := l.list(id)
		if !ok {
			continue // a policy names a list this version does not have
		}
		prefixes, err := l.fetch(ctx, list)
		if err == nil {
			err = l.shrunk(ctx, id, len(prefixes))
		}
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			l.failed(ctx, id, err)
			continue
		}
		if changed, err := l.repo.SaveGoodBotRanges(ctx, id, prefixes); err != nil {
			log.Printf("[goodbot-fetcher] %s: store: %v", id, err)
		} else if changed {
			log.Printf("[goodbot-fetcher] %s: %d prefixes stored", id, len(prefixes))
		}
	}
	return l.repo.MarkStaleGoodBotLists(ctx, readyListStale)
}

// shrunk refuses a list under half the size of the stored one while that is fresh. An operator that does
// shorten its list is believed once the last good fetch is readyListStale old.
func (l *readyLists) shrunk(ctx context.Context, id string, n int) error {
	had, err := l.repo.FreshGoodBotCount(ctx, id, readyListStale)
	if err == nil && 2*n < had {
		err = fmt.Errorf("the answer holds %d prefixes, under half of the %d stored", n, had)
	}
	return err
}

// failed notes why a list was not fetched.
func (l *readyLists) failed(ctx context.Context, id string, cause error) {
	fetched, before, err := l.repo.SaveGoodBotError(ctx, id, cause.Error())
	if err != nil {
		log.Printf("[goodbot-fetcher] %s: store: %v", id, err)
	}
	switch {
	case fetched != nil && time.Since(*fetched) > readyListWarn:
		log.Printf("[goodbot-fetcher] WARNING %s: not fetched since %s, the list of that day is still used: %v",
			id, fetched.Format(time.DateOnly), cause)
	case fetched == nil && before == cause.Error():
		// Said already: a list that was never fetched is tried every readyListRetry.
	default:
		log.Printf("[goodbot-fetcher] %s: %v", id, cause)
	}
}

// fetch returns the addresses of every URL of the list together.
func (l *readyLists) fetch(ctx context.Context, list engine.GoodBotList) ([]string, error) {
	var found []netip.Prefix
	for _, address := range list.Lists {
		body, err := l.get(ctx, address)
		if err != nil {
			return nil, err
		}
		in, err := addressesIn(body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", address, err)
		}
		if len(in) == 0 {
			return nil, fmt.Errorf("%s: no address in the answer", address)
		}
		found = append(found, in...)
	}
	return checkedRanges(found)
}

func (l *readyLists) get(ctx context.Context, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("only https addresses are fetched")
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // read side of the body; a close error changes nothing
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", address, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReadyAnswer+1))
	if err == nil && len(body) > maxReadyAnswer {
		err = fmt.Errorf("%s: the answer is over %d bytes", address, maxReadyAnswer)
	}
	return body, err
}

// addressesIn returns every address and prefix of the body: the strings of a JSON answer, or the words
// of a text. A page, an error report and a JSON answer that was cut off are refused, since they can hold
// an address too.
func addressesIn(body []byte) ([]netip.Prefix, error) {
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\ufeff")))
	text := string(body)
	switch {
	case bytes.HasPrefix(body, []byte("<")):
		return nil, errors.New("the answer is a page, not a list")
	case bytes.HasPrefix(body, []byte("{")), bytes.HasPrefix(body, []byte("[")):
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("the answer is not complete JSON: %w", err)
		}
		object, _ := doc.(map[string]any)
		for key := range object {
			switch strings.ToLower(key) {
			case "error", "errors", "message":
				return nil, errors.New("the answer is an error report")
			}
		}
		text = strings.Join(jsonStrings(doc, nil), " ")
	}
	var out []netip.Prefix
	for _, word := range strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`,;"'<>[](){}`, r) }) {
		p, err := netip.ParsePrefix(word)
		if err != nil {
			a, err := netip.ParseAddr(word)
			if err != nil || a.Zone() != "" {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func jsonStrings(v any, out []string) []string {
	switch v := v.(type) {
	case string:
		return append(out, v)
	case []any:
		for _, e := range v {
			out = jsonStrings(e, out)
		}
	case map[string]any:
		for _, e := range v {
			out = jsonStrings(e, out)
		}
	}
	return out
}

// checkedRanges returns the public prefixes sorted and once each, or why no crawler list looks like this.
func checkedRanges(found []netip.Prefix) ([]string, error) {
	seen := map[netip.Prefix]bool{}
	var out []string
	var ipv4 uint64
	for _, p := range found {
		if p.Addr().Is4In6() { // masked, so it has at least the 96 bits of the mapping
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		narrowest := minReadyIPv6Bits
		if p.Addr().Is4() {
			narrowest = minReadyIPv4Bits
		}
		if p.Bits() < narrowest {
			return nil, fmt.Errorf("the answer holds %s, wider than /%d", p, narrowest)
		}
		if (p.Addr().Is6() && !globalIPv6.Contains(p.Addr())) || slices.ContainsFunc(notPublic, p.Overlaps) {
			continue
		}
		if p.Addr().Is4() {
			ipv4 += 1 << (32 - p.Bits())
		}
		out = append(out, p.String())
	}
	switch {
	case len(out) == 0:
		return nil, errors.New("no public address in the answer")
	case len(out) > maxReadyPrefixes:
		return nil, fmt.Errorf("the answer holds %d prefixes, over %d", len(out), maxReadyPrefixes)
	case ipv4 > maxReadyIPv4:
		return nil, fmt.Errorf("the answer covers %d IPv4 addresses, over %d", ipv4, maxReadyIPv4)
	}
	slices.Sort(out)
	return out, nil
}
