package agentserver

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// listServer answers each path with the body set for it, and 404 for a path without one.
type listServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string]string
	hits   map[string]int
}

func newListServer(t *testing.T) *listServer {
	t.Helper()
	s := &listServer{bodies: map[string]string{}, hits: map[string]int{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/")
		s.hits[name]++
		body, ok := s.bodies[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) set(name, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies[name] = body
}

func (s *listServer) asked() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.hits)
}

func (s *listServer) fetch(l *readyLists, names ...string) ([]string, error) {
	var list engine.GoodBotList
	for _, name := range names {
		list.Lists = append(list.Lists, s.URL+"/"+name)
	}
	return l.fetch(context.Background(), list)
}

// list stands for the catalogue: every list is on this server, under its own name.
func (s *listServer) list(id string) (engine.GoodBotList, bool) {
	return engine.GoodBotList{ID: id, Lists: []string{s.URL + "/" + id}}, true
}

// lists is a fetcher that asks this server and notes the projects it pushes.
func (s *listServer) lists(repo *repository.WAFRepo, pushed *[]string) *readyLists {
	l := trusting(newReadyLists(repo, func(project string) { *pushed = append(*pushed, project) }), s)
	l.list = s.list
	return l
}

func trusting(l *readyLists, s *listServer) *readyLists {
	l.client.Transport = s.Client().Transport
	return l
}

func TestReadyListTakesEveryAddressOfJSONAndText(t *testing.T) {
	s := newListServer(t)
	s.set("json", `{"creationTime":"2026-01-01T10:00:00.000000","prefixes":[{"ipv4Prefix":"11.0.2.0/27"},`+
		`{"ipv6Prefix":"2001:db9:1::/48"}],"0":{"ip":"11.51.100.7","note":"EU"}}`)
	// Local, private, shared and reserved addresses are left out, and a mapped one is the IPv4 it holds.
	s.set("text", "\ufeff11.0.113.9\r\n11.0.113.9, 2001:db9::5\n::ffff:11.0.113.10 ::ffff:11.4.0.0/110\n"+
		"10.1.2.3 127.0.0.1 100.64.0.1 169.254.1.1 172.16.0.1 192.168.1.1 192.0.0.8 192.0.2.1 198.18.0.1\n"+
		"198.51.100.1 203.0.113.1 224.0.0.1 240.0.0.1 ::1 fe80::1 fd00::1 2001:db8::1 3fff::1 64:ff9b::a00:1\n"+
		"::ffff:10.0.0.1 169.252.0.0/14 not-an-address\n")
	got, err := s.fetch(trusting(newReadyLists(nil, nil), s), "json", "text")
	want := []string{"11.0.113.10/32", "11.0.113.9/32", "11.0.2.0/27", "11.4.0.0/14", "11.51.100.7/32",
		"2001:db9:1::/48", "2001:db9::5/128"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
}

func TestReadyListLimits(t *testing.T) {
	lines := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format+"\n", i/256, i%256)
		}
		return b.String()
	}
	wide := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "11.%d.0.0/16\n", i)
		}
		return b.String()
	}
	padded := func(size int) string { return "11.0.113.9" + strings.Repeat(" ", size-len("11.0.113.9")) }

	s := newListServer(t)
	l := trusting(newReadyLists(nil, nil), s)
	if l.client.Timeout != 10*time.Second {
		t.Errorf("timeout %v, want 10 s", l.client.Timeout)
	}
	for name, body := range map[string]string{
		"ipv4-14":       "11.0.0.0/14",
		"ipv6-32":       "2001:db9::/32",
		"prefixes-5000": lines(5000, "11.0.%d.%d"),
		"addresses":     wide(15),
		"size":          padded(2 << 20),
	} {
		s.set(name, body)
		if _, err := s.fetch(l, name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := newListServer(t)
	other.set("x", "11.0.113.9")
	s.set("good", "11.0.113.9")
	redirects := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/elsewhere":
			http.Redirect(w, r, other.URL+"/x", http.StatusFound)
		case "/plain":
			http.Redirect(w, r, "http://"+r.Host+"/list", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/list", http.StatusFound)
		default:
			_, _ = w.Write([]byte("11.0.113.9"))
		}
	}))
	t.Cleanup(redirects.Close)
	get := func(address string) error {
		_, err := l.fetch(context.Background(), engine.GoodBotList{Lists: []string{address}})
		return err
	}
	if err := get(redirects.URL + "/here"); err != nil {
		t.Errorf("a redirect on the same host: %v", err)
	}
	for _, path := range []string{"/elsewhere", "/plain"} {
		if err := get(redirects.URL + path); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v", path, err)
		}
	}
	if len(other.asked()) != 0 {
		t.Error("the other host was asked")
	}
	if err := get("http://11.0.2.1/list"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http: %v", err)
	}
	for name, c := range map[string]struct{ body, why string }{
		"empty":           {"", "no address"},
		"a page":          {"<html>try later</html>", "is a page"},
		"a page naming":   {"\n <p>Access denied, your IP is 11.0.113.9</p>", "is a page"},
		"a JSON error":    {`{"error":"rate limited: 11.0.113.9"}`, "error report"},
		"a JSON errors":   {`{"success":false,"errors":["11.0.113.9"]}`, "error report"},
		"a JSON message":  {`{"Message":"11.0.113.9 is not allowed"}`, "error report"},
		"cut JSON":        {`{"prefixes":[{"ipv4Prefix":"11.0.2.0/27"},`, "not complete JSON"},
		"cut JSON array":  {`["11.0.2.0/27",`, "not complete JSON"},
		"private only":    {"10.1.2.3 127.0.0.1", "no public address"},
		"ipv4-13":         {"11.0.0.0/13", "wider than /14"},
		"ipv6-31":         {"2001:db9::/31", "wider than /32"},
		"mapped and wide": {"::ffff:11.0.0.0/108", "wider than /14"},
		"prefixes":        {lines(5001, "11.0.%d.%d"), "over 5000"},
		"many-addresses":  {wide(16), "over 1000000"},
		"too-large":       {padded(2<<20 + 1), "over 2097152 bytes"},
		"every address":   {"11.0.113.9 0.0.0.0/0", "wider than /14"},
	} {
		s.set(name, c.body)
		if _, err := s.fetch(l, name); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want %q", name, err, c.why)
		}
	}
	// One URL of a list that fails fails the list.
	if _, err := s.fetch(l, "good", "missing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a failing second address: %v", err)
	}
}

// listDB is a database with no stored list, and none left behind.
func listDB(t *testing.T) *tlsDB {
	t.Helper()
	f := newTLSDB(t)
	forget := func() { f.exec(`DELETE FROM good_bot_ranges`) }
	forget()
	t.Cleanup(forget)
	return f
}

func naming(known string) []byte {
	return []byte(`{"challenge":{"enabled":true},"bot_protection":{"good_bots":[{"id":"x","name":"x","known":"` +
		known + `","skip":["challenge"]}]}}`)
}

func (f *tlsDB) generation(agentID string) int64 {
	g, _ := f.repo.WAF.GetBundleGeneration(context.Background(), agentID)
	return g
}

// bundleRanges are the good bot parts of the bundle of an agent.
func (f *tlsDB) bundleRanges(agent string) (ranges map[string][]string, stale []string, raw []byte) {
	f.t.Helper()
	raw, _, err := f.s.BundleLoader.LoadBundle(context.Background(), f.project, agent)
	if err != nil {
		f.t.Fatal(err)
	}
	var bundle struct {
		Ranges map[string][]string `json:"good_bot_ranges"`
		Stale  []string            `json:"good_bot_ranges_stale"`
	}
	if err := json.Unmarshal(raw, &bundle); err != nil {
		f.t.Fatal(err)
	}
	return bundle.Ranges, bundle.Stale, raw
}

func TestDBReadyListsAreStoredSentAndRaiseTheBundle(t *testing.T) {
	f := listDB(t)
	ctx := context.Background()

	a := f.boundAgent("edge-a@waf")
	app := f.app(a.id)
	if err := f.repo.Project.UpsertConfig(ctx, f.project, naming("ahrefs"), 2); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.WAF.UpsertAppConfig(ctx, app, naming("stripe"), 2); err != nil {
		t.Fatal(err)
	}
	other := f.otherProject()
	b := other.boundAgent("edge-b@waf")
	other.app(b.id)
	third := f.otherProject()
	if err := f.repo.Project.UpsertConfig(ctx, third.project, naming("pingdom"), 2); err != nil {
		t.Fatal(err)
	}

	s := newListServer(t)
	for name, body := range map[string]string{
		"google": "11.0.2.0/27", "bing": "11.0.2.32/27", "apple": "11.0.2.64/27", "duckduckgo": "11.0.2.96",
		"ahrefs": "11.51.100.0/24", "stripe": "11.0.113.4", "pingdom": "11.0.113.6", "openai_search": "11.0.113.8",
	} {
		s.set(name, body)
	}
	var pushes []string
	l := s.lists(f.repo.WAF, &pushes)
	pass := func(set string) {
		pushes = nil
		f.exec(`UPDATE good_bot_ranges SET ` + set)
		l.pass(ctx)
	}
	due := func() { pass(`checked_at = NOW() - INTERVAL '6 hours 1 second'`) }
	// Other tests leave projects behind that name lists too, so only these three are looked at.
	pushed := func(what string, project, pingdom bool) {
		t.Helper()
		if slices.Contains(pushes, f.project) != project || slices.Contains(pushes, third.project) != pingdom ||
			slices.Contains(pushes, other.project) {
			t.Errorf("%s: pushed %v; this project %s wanted %v, the pingdom one %s wanted %v", what, pushes,
				f.project, project, third.project, pingdom)
		}
	}

	first, firstOther := f.generation(a.id), f.generation(b.id)
	l.pass(ctx)
	asked := s.asked()
	for _, id := range []string{"google", "bing", "apple", "duckduckgo", "ahrefs", "stripe", "pingdom"} {
		if asked[id] != 1 {
			t.Errorf("%s asked %d times, want 1", id, asked[id])
		}
	}
	if asked["openai_search"] != 0 {
		t.Error("a list nobody names was fetched")
	}
	raised := f.generation(a.id)
	if raised <= first || f.generation(b.id) != firstOther {
		t.Fatalf("after the first fetch: generation %d to %d, the other agent %d to %d",
			first, raised, firstOther, f.generation(b.id))
	}
	pushed("the first fetch", true, true)
	want := map[string][]string{"ahrefs": {"11.51.100.0/24"}, "stripe": {"11.0.113.4/32"}}
	got, _, raw := f.bundleRanges(a.name)
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("bundle ranges %v, want %v", got, want)
	}
	if got, _, _ := other.bundleRanges(b.name); got != nil {
		t.Errorf("a bundle that names no list has ranges: %v", got)
	}
	// The size of a bundle is that of its longest form, the one with every name.
	size, err := f.s.BundleBytes(ctx, f.project, a.id, nil)
	if named := len(engine.WithCrawlerNames(raw, false)); err != nil || size != named || named <= len(raw) {
		t.Errorf("bundle size %d, %v; want %d, over %d", size, err, named, len(raw))
	}

	// Nothing is due, then everything is and nothing changed.
	pushes = nil
	l.pass(ctx)
	if got := s.asked()["ahrefs"]; got != 1 {
		t.Errorf("asked %d times within 6 hours", got)
	}
	due()
	if got := s.asked()["ahrefs"]; got != 2 || f.generation(a.id) != raised {
		t.Errorf("an unchanged list: asked %d times, generation %d", got, f.generation(a.id))
	}
	pushed("nothing changed", false, false)

	// A list nobody names changes, then one that an application of this project names.
	s.set("google", "11.0.2.0/28")
	due()
	if f.generation(a.id) != raised {
		t.Errorf("a list the agent does not use: generation %d, want %d", f.generation(a.id), raised)
	}
	pushed("a list nobody names", false, false)
	s.set("stripe", "11.0.113.5")
	due()
	if f.generation(a.id) <= raised {
		t.Error("a list an application names changed and the bundle was not raised")
	}
	raised = f.generation(a.id)
	pushed("a list an application names", true, false)

	// A clock that was ahead for a while leaves stamps in the future: the lists are still fetched, and a
	// change of another list is still seen.
	before := s.asked()["ahrefs"]
	pass(`checked_at = NOW() + INTERVAL '1 day', changed_at = CASE list_id WHEN 'google' THEN NOW() + INTERVAL '1 day' ELSE changed_at END`)
	if got := s.asked()["ahrefs"]; got != before+1 {
		t.Errorf("a try stamped in the future: asked %d times, want %d", got, before+1)
	}
	s.set("pingdom", "11.0.113.7")
	due()
	pushed("a change older than a stamp in the future", false, true)

	// A failed answer keeps the stored list and notes why.
	s.set("ahrefs", "")
	due()
	var lastError string
	if err := f.repo.DB.QueryRow(ctx, `SELECT last_error FROM good_bot_ranges WHERE list_id = 'ahrefs'`).Scan(&lastError); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := f.bundleRanges(a.name); !slices.Equal(got["ahrefs"], want["ahrefs"]) ||
		!strings.Contains(lastError, "no address") || f.generation(a.id) != raised {
		t.Errorf("after a failed fetch: %v, %q, generation %d", got, lastError, f.generation(a.id))
	}
	pushed("a failed fetch", false, false)

	// While one control plane holds the lock another fetches nothing, and pushes what it finds changed.
	release, ok, err := f.repo.WAF.TryGoodBotLock(ctx)
	if err != nil || !ok {
		t.Fatalf("lock: %v %v", ok, err)
	}
	f.exec(`UPDATE good_bot_ranges SET checked_at = NOW() - INTERVAL '6 hours 1 second'`)
	beforeLocked := s.asked()
	pushes = nil
	s.lists(f.repo.WAF, &pushes).pass(ctx)
	release()
	if !maps.Equal(s.asked(), beforeLocked) {
		t.Errorf("without the lock: asked %v, before %v", s.asked(), beforeLocked)
	}
	pushed("a control plane that did not fetch", true, true)

	// A bundle is not made without the ranges when they cannot be read.
	f.exec(`ALTER TABLE good_bot_ranges RENAME TO good_bot_ranges_gone`)
	_, _, err = f.s.BundleLoader.LoadBundle(ctx, f.project, a.name)
	f.exec(`ALTER TABLE good_bot_ranges_gone RENAME TO good_bot_ranges`)
	if err == nil {
		t.Error("a bundle was made although the ranges could not be read")
	}
}

func TestDBReadyListNeverFetchedIsRetriedAndAnOldOneIsStale(t *testing.T) {
	f := listDB(t)
	ctx := context.Background()
	logged := captureLog(t)

	a := f.boundAgent("edge-a@waf")
	f.app(a.id)
	if err := f.repo.Project.UpsertConfig(ctx, f.project, naming("ahrefs"), 2); err != nil {
		t.Fatal(err)
	}
	s := newListServer(t)
	for _, id := range []string{"google", "bing", "apple", "duckduckgo"} {
		s.set(id, "11.0.2.1")
	}
	var pushes []string
	l := s.lists(f.repo.WAF, &pushes)
	pass := func(set string) {
		pushes = nil
		f.exec(`UPDATE good_bot_ranges SET ` + set)
		l.pass(ctx)
	}
	retry := func() { pass(`checked_at = NOW() - INTERVAL '15 minutes 1 second'`) }
	asked := func(ahrefs, google int) {
		t.Helper()
		if got := s.asked(); got["ahrefs"] != ahrefs || got["google"] != google {
			t.Fatalf("asked ahrefs %d and google %d times, want %d and %d", got["ahrefs"], got["google"], ahrefs, google)
		}
	}
	said := func(want int) {
		t.Helper()
		if got := strings.Count(logged.String(), "[goodbot-fetcher] ahrefs: "); got != want {
			t.Errorf("%d log lines for ahrefs, want %d:\n%s", got, want, logged.String())
		}
	}

	l.pass(ctx) // ahrefs answers 404
	asked(1, 1)
	said(1)
	pass(`checked_at = NOW() - INTERVAL '14 minutes 50 seconds'`)
	asked(1, 1)
	retry()
	asked(2, 1)
	said(1) // the same error is not logged again
	s.set("ahrefs", "")
	retry()
	asked(3, 1)
	said(2)
	l.pass(ctx)
	asked(3, 1) // a failed fetch is not tried again at once
	s.set("ahrefs", "11.51.100.0/24")
	retry()
	asked(4, 1)
	retry()
	asked(4, 1) // it has data now

	raised := f.generation(a.id)
	// turned reports the stale ids of the bundle, and whether the last pass raised and pushed it.
	turned := func(what string, wantStale []string, wantTurn bool) {
		t.Helper()
		ranges, stale, raw := f.bundleRanges(a.name)
		if !slices.Equal(stale, wantStale) || len(ranges["ahrefs"]) != 1 ||
			strings.Contains(string(raw), "good_bot_ranges_stale") != (wantStale != nil) {
			t.Errorf("%s: stale %v, ranges %v, want stale %v", what, stale, ranges, wantStale)
		}
		g := f.generation(a.id)
		if (g > raised) != wantTurn || slices.Contains(pushes, f.project) != wantTurn {
			t.Errorf("%s: generation %d to %d, pushed %v, want a change: %v", what, raised, g, pushes, wantTurn)
		}
		raised = g
	}
	s.set("ahrefs", "") // fails from here
	pass(`fetched_at = NOW() - INTERVAL '47 hours 59 minutes'`)
	turned("under 48 hours", nil, false)
	pass(`fetched_at = NOW() - INTERVAL '48 hours 1 second'`)
	// The search engines turned old too; the project names none of them, so only ahrefs is listed.
	turned("over 48 hours", []string{"ahrefs"}, true)
	pushes = nil
	l.pass(ctx)
	turned("still old", []string{"ahrefs"}, false)
	if strings.Contains(logged.String(), "WARNING ahrefs") {
		t.Error("warned after two days")
	}
	pass(`fetched_at = NOW() - INTERVAL '8 days', checked_at = NOW() - INTERVAL '6 hours 1 second'`)
	if !strings.Contains(logged.String(), "WARNING ahrefs: not fetched since") {
		t.Errorf("no warning after 7 days:\n%s", logged.String())
	}
	failed := s.asked()["ahrefs"]
	l.pass(ctx)
	if got := s.asked()["ahrefs"]; got != failed {
		t.Errorf("a list with data that failed was asked again at once: %d, then %d", failed, got)
	}
	s.set("ahrefs", "11.51.100.0/24")
	pass(`checked_at = NOW() - INTERVAL '6 hours 1 second'`)
	turned("fetched again, same addresses", nil, true)
}

func TestDBReadyListThatShrinksOrCannotBeRaisedIsKept(t *testing.T) {
	f := listDB(t)
	ctx := context.Background()
	a := f.boundAgent("edge-a@waf")
	f.app(a.id)
	if err := f.repo.Project.UpsertConfig(ctx, f.project, naming("ahrefs"), 2); err != nil {
		t.Fatal(err)
	}
	s := newListServer(t)
	var pushes []string
	l := s.lists(f.repo.WAF, &pushes)
	stored := func() int {
		ranges, _, _ := f.bundleRanges(a.name)
		return len(ranges["ahrefs"])
	}
	answer := func(body, set string, want int) {
		t.Helper()
		s.set("ahrefs", body)
		f.exec(`UPDATE good_bot_ranges SET ` + set)
		l.pass(ctx)
		if got := stored(); got != want {
			t.Errorf("%q: %d prefixes stored, want %d", body, got, want)
		}
	}
	const due = `checked_at = NOW() - INTERVAL '6 hours 1 second'`
	four := "11.51.100.1 11.51.100.2 11.51.100.3 11.51.100.4"
	s.set("ahrefs", four)
	l.pass(ctx)
	answer("11.51.100.1", due, 4)
	var lastError string
	if err := f.repo.DB.QueryRow(ctx, `SELECT last_error FROM good_bot_ranges WHERE list_id = 'ahrefs'`).Scan(&lastError); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lastError, "1 prefixes, under half of the 4 stored") {
		t.Errorf("error noted: %q", lastError)
	}
	answer("11.51.100.1 11.51.100.2", due, 2) // half is believed
	answer(four, due, 4)
	answer("11.51.100.1", due+`, fetched_at = NOW() - INTERVAL '47 hours'`, 4)
	answer("11.51.100.1", due+`, fetched_at = NOW() - INTERVAL '48 hours 1 second'`, 1)

	// The list and the bundles it raises are stored together, or neither.
	without := func(write func() error) error {
		f.exec(`ALTER TABLE waf_agent_bundles RENAME TO waf_agent_bundles_gone`)
		defer f.exec(`ALTER TABLE waf_agent_bundles_gone RENAME TO waf_agent_bundles`)
		return write()
	}
	err := without(func() error {
		_, err := f.repo.WAF.SaveGoodBotRanges(ctx, "ahrefs", []string{"11.51.100.9/32"})
		return err
	})
	if ranges, _, _ := f.bundleRanges(a.name); err == nil || !slices.Equal(ranges["ahrefs"], []string{"11.51.100.1/32"}) {
		t.Errorf("a list whose bundles could not be raised: %v, stored %v", err, ranges["ahrefs"])
	}
	f.exec(`UPDATE good_bot_ranges SET fetched_at = NOW() - INTERVAL '3 days'`)
	err = without(func() error { return f.repo.WAF.MarkStaleGoodBotLists(ctx, readyListStale) })
	if _, stale, _ := f.bundleRanges(a.name); err == nil || stale != nil {
		t.Errorf("a mark whose bundles could not be raised: %v, stale %v", err, stale)
	}
}

func TestDBServerFetchesTheReadyLists(t *testing.T) {
	f := listDB(t)
	s := newListServer(t)
	for _, id := range searchEngineLists {
		s.set(id, "11.0.2.1")
	}
	crawler := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}`))
	}))
	defer crawler.Close()
	oldEndpoints, oldLists, oldTransport := goodBotEndpoints, readyListByID, readyTransport
	defer func() { goodBotEndpoints, readyListByID, readyTransport = oldEndpoints, oldLists, oldTransport }()
	goodBotEndpoints = []goodBotEndpoint{{name: "Googlebot", url: crawler.URL}}
	readyListByID, readyTransport = s.list, s.Client().Transport

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := NewServerWithGoodBots(ctx, f.repo, NewDecisionBroker())
	stored, crawlers := 0, 0
	for deadline := time.Now().Add(10 * time.Second); (stored < len(searchEngineLists) || crawlers == 0) && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) FROM good_bot_ranges WHERE list_id = ANY($1)
			AND cardinality(prefixes) > 0`, searchEngineLists).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		crawlers = len(server.CrawlerRanges("Googlebot"))
	}
	if stored != len(searchEngineLists) {
		t.Errorf("%d lists stored by the server, want %d", stored, len(searchEngineLists))
	}
}
