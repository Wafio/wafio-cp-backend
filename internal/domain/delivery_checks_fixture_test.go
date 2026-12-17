package domain

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/testutil/jsonfixture"
)

// deliveryCase is one case of the table the dashboard and the WAF agent check themselves against: what
// went in, and either the field and the message that were refused or the form that is stored.
type deliveryCase[T any] struct {
	Name    string `json:"name"`
	In      T      `json:"in"`
	Field   string `json:"field,omitempty"`
	Message string `json:"message,omitempty"`
	Result  *T     `json:"result,omitempty"`
}

// runDelivery normalizes in and records the outcome.
func runDelivery[T any](t *testing.T, name string, in T, normalize func(*T) error) deliveryCase[T] {
	t.Helper()
	c := deliveryCase[T]{Name: name, In: in}
	out := in
	var fe *DeliveryFieldError
	switch err := normalize(&out); {
	case errors.As(err, &fe):
		c.Field, c.Message = fe.Field, fe.Msg
	case err != nil:
		t.Fatalf("%s: %v", name, err)
	default:
		c.Result = &out
	}
	return c
}

type stringCase struct {
	Name    string `json:"name"`
	In      string `json:"in"`
	Message string `json:"message,omitempty"`
}

// The dashboard checks the Speed tab, the main host name and the path prefix itself, with the same
// messages, and the WAF agent applies the same limits to the bundle; their tests read the copy of this
// file. The agent is never stricter than these cases.
func TestFrontendDeliveryChecksFixture(t *testing.T) {
	var compression []deliveryCase[Compression]
	for _, tc := range compressionCases {
		compression = append(compression, runDelivery(t, tc.name, tc.in, func(c *Compression) error { return c.Normalize() }))
	}
	var staticFiles []deliveryCase[StaticFiles]
	for _, tc := range staticFilesCases {
		staticFiles = append(staticFiles, runDelivery(t, tc.name, tc.in, func(s *StaticFiles) error { return s.Normalize() }))
	}
	var cache []deliveryCase[Cache]
	for _, tc := range cacheCases {
		cache = append(cache, runDelivery(t, tc.name, tc.in, func(c *Cache) error { return c.Normalize() }))
	}

	var prefixes []stringCase
	for _, p := range []string{"", "/shop", "/shop/cart", "/a.b", "/" + longName[:55], "/", "shop", "/shop/", "//shop", "/shop//cart", "/.", "/..",
		"/shop/../admin", "/shop cart", "/shop?x", "/shop#x", "/shop%2fx", `/shop\x`, "/shöp", "/" + longName + longName + longName + longName + longName} {
		prefixes = append(prefixes, stringCase{"strip_path_prefix " + shortName(p), p, CheckStripPathPrefix(p)})
	}

	var pathUpstreams []pathUpstreamsCase
	for _, tc := range pathUpstreamsCases() {
		c := pathUpstreamsCase{Name: tc.name, In: tc.in}
		if fe := CheckPathUpstreams(tc.in); fe != nil {
			c.Field, c.Message = fe.Field, fe.Msg
		}
		pathUpstreams = append(pathUpstreams, c)
	}

	type purgeCase struct {
		Name    string `json:"name"`
		Scope   string `json:"scope"`
		URL     string `json:"url"`
		Message string `json:"message,omitempty"`
		Field   string `json:"field,omitempty"`
		Result  string `json:"result,omitempty"`
	}
	var purges []purgeCase
	for _, in := range [][2]string{
		{"app", ""}, {"url", "/products/42"}, {"url", "/p?b=2&a=1"}, {"url", "HTTPS://Shop.Example.COM:443/Products/42?Q=1"},
		{"url", "http://shop.example.com:8080/x"}, {"url", "https://shop.example.com"}, {"prefix", "/blog/"}, {"prefix", "https://shop.example.com/blog"},
		{"url", ""}, {"url", "products/42"}, {"url", "ftp://shop.example.com/x"}, {"url", "https://user@shop.example.com/x"},
		{"url", "/a b"}, {"url", "/a#b"}, {"prefix", "/blog?a=1"}, {"all", "/x"},
	} {
		c := purgeCase{Name: in[0] + " " + shortName(in[1]), Scope: in[0], URL: in[1]}
		got, err := NormalizePurge(in[0], in[1])
		var fe *DeliveryFieldError
		if errors.As(err, &fe) {
			c.Field, c.Message = fe.Field, fe.Msg
		} else {
			c.Result = got
		}
		purges = append(purges, c)
	}

	var canonical []struct {
		Name    string   `json:"name"`
		Host    string   `json:"host"`
		Hosts   []string `json:"hosts"`
		Message string   `json:"message,omitempty"`
	}
	hosts := []string{"shop.example.com", "www.shop.example.com"}
	for _, h := range []string{"", "shop.example.com", "www.shop.example.com", "other.example.com", "shop.example"} {
		canonical = append(canonical, struct {
			Name    string   `json:"name"`
			Host    string   `json:"host"`
			Hosts   []string `json:"hosts"`
			Message string   `json:"message,omitempty"`
		}{"main host " + shortName(h), h, hosts, CheckCanonicalHost(h, hosts)})
	}

	jsonfixture.Check(t, "../../test/frontend-fixtures/delivery-checks.json", struct {
		Compression []deliveryCase[Compression] `json:"compression"`
		StaticFiles []deliveryCase[StaticFiles] `json:"static_files"`
		Cache       []deliveryCase[Cache]       `json:"cache"`
		PathPrefix  []stringCase                `json:"strip_path_prefix"`
		PathUps     []pathUpstreamsCase         `json:"path_upstreams"`
		MainHost    any                         `json:"canonical_host"`
		Purge       any                         `json:"purge"`
	}{compression, staticFiles, cache, prefixes, pathUpstreams, canonical, purges})
}

// pathUpstreamsCase is one list of proxy_config.path_upstreams and, when it is refused, the field with
// its position and the message. A list that is valid has neither.
type pathUpstreamsCase struct {
	Name    string         `json:"name"`
	In      []PathUpstream `json:"in"`
	Field   string         `json:"field,omitempty"`
	Message string         `json:"message,omitempty"`
}

type pathUpstreamsInput struct {
	name string
	in   []PathUpstream
}

// pathUpstreamsCases lists a case for every rule of the contract of path_upstreams, the valid and the
// refused side of each. The WAF agent and the dashboard run the same table.
func pathUpstreamsCases() []pathUpstreamsInput {
	one := func(p, u string) []PathUpstream { return []PathUpstream{{Path: p, UpstreamURL: u}} }
	const ok = "http://127.0.0.1:8080"
	// nm names a case by its text, or by its size when the text is long, so that 512 and 513 bytes differ.
	nm := func(s string) string {
		if len(s) > 40 {
			return fmt.Sprintf("%d bytes", len(s))
		}
		return shortName(s)
	}
	var out []pathUpstreamsInput
	add := func(name string, in []PathUpstream) { out = append(out, pathUpstreamsInput{name, in}) }

	add("no list", nil)
	add("empty list", []PathUpstream{})
	add("every key", []PathUpstream{
		{Path: "/app", UpstreamURL: ok},
		{Path: "/api", UpstreamURL: "unix:/run/api.sock", StripPath: true},
		{Path: "/blog", UpstreamURL: "fcgi:unix:/run/php/blog.sock", FCGIDocRoot: "/srv/blog", FCGIIndex: "index.php", FCGIKeepConn: true},
	})
	add("an entry with no path", []PathUpstream{{UpstreamURL: ok}})
	add("an entry with no upstream_url", []PathUpstream{{Path: "/app"}})
	add("the second entry is refused", []PathUpstream{{Path: "/app", UpstreamURL: ok}, {Path: "/api", UpstreamURL: "ftp://x"}})
	add("path before upstream_url", one("app", "ftp://x"))

	for _, p := range []string{"/app", "/app/v1", "/a.b", "/~user", "/app-2/x_y", "/" + longName[:55], "/" + strings.Repeat("a", 255)} {
		add("path "+nm(p), one(p, ok))
	}
	for _, p := range []string{"", "app", "/", "/app/", "//app", "/app//x", "/.", "/..", "/app/../x", "/app/./x", "/a b", "/a?b", "/a#b",
		"/a%2fb", `/a\b`, "/äpp", "/a\tb", "/" + strings.Repeat("a", 256)} {
		add("path "+nm(p), one(p, ok))
	}
	add("the same path twice", []PathUpstream{{Path: "/app", UpstreamURL: ok}, {Path: "/app", UpstreamURL: "unix:/run/x.sock"}})
	add("a path twice with others between", []PathUpstream{{Path: "/a", UpstreamURL: ok}, {Path: "/b", UpstreamURL: ok}, {Path: "/a", UpstreamURL: ok}})
	add("paths that differ in case or by a segment", []PathUpstream{{Path: "/app", UpstreamURL: ok}, {Path: "/App", UpstreamURL: ok}, {Path: "/app/x", UpstreamURL: ok}})

	many := func(n int) []PathUpstream {
		l := make([]PathUpstream, n)
		for i := range l {
			l[i] = PathUpstream{Path: fmt.Sprintf("/p%d", i), UpstreamURL: ok}
		}
		return l
	}
	add("32 entries", many(32))
	add("33 entries", many(33))

	for _, u := range []string{
		"http://127.0.0.1:8080", "https://backend.example.com", "http://localhost", "http://localhost/", "http://127.0.0.1:1", "http://127.0.0.1:65535",
		"http://Host.Example.COM:80", "http://[::1]", "http://[::1]:8080", "https://[2001:db8::1]:443/",
		"unix:/run/api.sock", "http://unix:/run/api.sock:", "fcgi:unix:/run/php/blog.sock",
		"fcgi://127.0.0.1:9000", "fcgi://php", "fcgi://php/", "http://" + strings.Repeat("a", 505),
		"http://[2001:db8::1]:8080", "http://[::ffff:127.0.0.1]:80", "fcgi://[::1]:9000", "http://my_host-1.internal:8080", "https://_api-2", "http://127.0.0.1", "http://unix",
	} {
		add("upstream_url "+nm(u), one("/app", u))
	}
	for _, u := range []string{
		"", "127.0.0.1:8080", "backend", "ftp://host", "tcp://host:80", "fcgi:host:9000", "fcgi:/run/php.sock", "unix", "http:/host", "http:host",
		"HTTP://host", "Https://host", "FCGI://host", "UNIX:/run/api.sock",
		"http://", "http:///", "http://:8080", "http://host:", "http://host:0", "http://host:65536", "http://host:99999999999", "http://host:abc",
		"http://host:-1", "http://host:+80", "http://host:80:80", "http://[::1", "http://[]", "http://[]:80", "http://[::1]:0", "http://[::1]:70000",
		"http://[::1]x", "http://::1",
		"http://user@host", "http://user:secret@host:80", "https://@host", "fcgi://user@host:9000",
		"http://host/api", "http://host//", "https://host/x/", "fcgi://host/index.php", "http://host?x=1", "http://host/?x=1", "http://host#top", "http://host/#top",
		"http://host name", "http://host\ttab", "http://hóst", "http://host:80\u00e9",
		"unix:", "unix:run/api.sock", "unix:./api.sock", "unix:/run/api.sock?x", "fcgi:unix:", "fcgi:unix:run/php.sock", "fcgi:unix:/run/a b.sock",
		"http://unix:", "http://unix:run/api.sock:", "http://unix:/run/api.sock", "https://unix:/run/api.sock:",
		"http://[127.0.0.1]:3000", "http://[127.0.0.1]", "http://{backend}:3000", "http://a|b", "http://50%off", "http://host%41:80", "http://a+b", "http://a,b:80", "http://a;b",
		"http://[::1%25eth0]:80", "http://[fe80::1%eth0]:80", "http://[::1%25]:80", "http://[abc]:80", "http://[::g]:80", "http://[1:2:3:4:5:6:7:8:9]:80", "http://[::1]%25x",
		"http://unix:8080", "https://unix:8080", "fcgi://unix:9000", "http://unix:80/", "http://unix:0", "http://[unix]:80",
		"http://" + strings.Repeat("a", 506),
	} {
		add("upstream_url "+nm(u), one("/app", u))
	}
	add("upstream_url ws://", one("/app", "ws://127.0.0.1:8080"))
	add("upstream_url wss://", one("/app", "wss://backend.example.com/socket"))
	add("upstream_url WS://", one("/app", "WS://127.0.0.1:8080"))

	for _, d := range []string{"", "/", "/srv/blog", "/srv/blög", "/srv/my site", "/" + strings.Repeat("a", 511)} {
		add("fcgi_doc_root "+nm(d), []PathUpstream{{Path: "/blog", UpstreamURL: "fcgi:unix:/run/php.sock", FCGIDocRoot: d}})
	}
	for _, d := range []string{"srv/blog", "./blog", "blog", "/srv/\nblog", "/srv/\tblog", "/srv/\u0000", "/srv/\u007f", "/" + strings.Repeat("a", 512)} {
		add("fcgi_doc_root "+nm(d), []PathUpstream{{Path: "/blog", UpstreamURL: "fcgi:unix:/run/php.sock", FCGIDocRoot: d}})
	}
	add("fcgi_doc_root on a backend that is not FastCGI", []PathUpstream{{Path: "/blog", UpstreamURL: ok, FCGIDocRoot: "blog"}})
	for _, x := range []string{"", "index.php", "app.php", "public/index.php", "i", "a.b", strings.Repeat("a", 128)} {
		add("fcgi_index "+nm(x), []PathUpstream{{Path: "/blog", UpstreamURL: "fcgi://127.0.0.1:9000", FCGIIndex: x}})
	}
	for _, x := range []string{"/index.php", "index.php/", "../index.php", "a/../b", "a/./b", "a//b", ".", "..", "a b", "a?b", "a#b", "a%20b", `a\b`,
		"indéx.php", "a\tb", strings.Repeat("a", 129)} {
		add("fcgi_index "+nm(x), []PathUpstream{{Path: "/blog", UpstreamURL: "fcgi://127.0.0.1:9000", FCGIIndex: x}})
	}
	add("fcgi_index on a backend that is not FastCGI", []PathUpstream{{Path: "/blog", UpstreamURL: ok, FCGIIndex: "/x"}})
	add("strip_path and fcgi_keep_conn", []PathUpstream{{Path: "/blog", UpstreamURL: "fcgi://127.0.0.1:9000", StripPath: true, FCGIKeepConn: true}})
	return out
}

// shortName keeps the name of a generated case readable.
func shortName(s string) string {
	if s == "" {
		return "(empty)"
	}
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}
