package agentserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// The merged list stays IPv4; each crawler also gets its own list with both families, and keeps it when a
// later fetch fails.
func TestGoodBotFetcherKeepsEachCrawlersRanges(t *testing.T) {
	var down atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/g" && !down.Load():
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv6Prefix":"2001:4860:4801::/48"},{"ipv4Prefix":"66.249.64.0/27"}]}`))
		case r.URL.Path == "/b":
			_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"157.55.39.0/24"}]}`))
		default:
			http.Error(w, "down", http.StatusBadGateway)
		}
	}))
	defer ts.Close()
	old := goodBotEndpoints
	defer func() { goodBotEndpoints = old }()
	goodBotEndpoints = []goodBotEndpoint{{name: "Googlebot", url: ts.URL + "/g"}, {name: "Bingbot", url: ts.URL + "/b"}}

	pushes := 0
	f := &GoodBotFetcher{httpClient: ts.Client(), changed: func() { pushes++ }}
	check := func(merged, google, bing []string) {
		t.Helper()
		for what, got := range map[string][2][]string{
			"merged": {f.GetCIDRs(), merged}, "Googlebot": {f.CrawlerCIDRs("Googlebot"), google}, "Bingbot": {f.CrawlerCIDRs("Bingbot"), bing},
		} {
			if !slices.Equal(got[0], got[1]) {
				t.Errorf("%s: %v, want %v", what, got[0], got[1])
			}
		}
	}
	check(nil, nil, nil)
	f.refresh()
	google := []string{"2001:4860:4801::/48", "66.249.64.0/27"}
	bing := []string{"157.55.39.0/24"}
	check([]string{"66.249.64.0/27", "157.55.39.0/24"}, google, bing)
	down.Store(true)
	f.refresh()
	// A source that fails keeps its own list; the merged one holds what loaded this time.
	check(bing, google, bing)
	// A refresh that changes a list says so, one that brings the same lists does not.
	if pushes != 2 {
		t.Errorf("after the lists changed twice: %d calls", pushes)
	}
	f.refresh()
	down.Store(false)
	f.refresh()
	f.refresh()
	if pushes != 3 {
		t.Errorf("after one more change between refreshes that bring the same: %d calls", pushes)
	}
}

// The server that starts the fetching has the ranges for its warnings, and sends the bundles again when a list
// loaded.
func TestServerWithGoodBotsPushesAFetchedList(t *testing.T) {
	connected := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-connected
		_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}`))
	}))
	defer ts.Close()
	old := goodBotEndpoints
	defer func() { goodBotEndpoints = old }()
	goodBotEndpoints = []goodBotEndpoint{{name: "Googlebot", url: ts.URL}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := NewServerWithGoodBots(ctx, nil, NewDecisionBroker())
	s.BundleLoader = namedBundles{}
	log := &sentLog{}
	s.registerStream(&streamHandle{projectID: e2eProject, credentialID: sharedCred, agentName: "edge", agentKind: "waf",
		agentID: wafIDA, send: log.send, connectedAt: time.Now()})
	close(connected)

	sent := func() int {
		log.mu.Lock()
		defer log.mu.Unlock()
		return len(log.msgs)
	}
	for deadline := time.Now().Add(10 * time.Second); sent() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if sent() == 0 {
		t.Error("no bundle was pushed for the fetched list")
	}
	if got := s.CrawlerRanges("Googlebot"); !slices.Equal(got, []string{"66.249.64.0/27"}) {
		t.Errorf("ranges for the warnings: %v", got)
	}
}
