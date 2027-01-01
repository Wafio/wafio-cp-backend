package httpadapter

import (
	"context"
	"net"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/config"
)

func TestForwardingFromAnUntrustedLocalProxyIsNoted(t *testing.T) {
	t.Cleanup(func() { handlers.ProxyNotTrusted.Store(false) })
	for _, tc := range []struct {
		name, peer, header string
		trusted            []string
		want               bool
	}{
		{"loopback", "127.0.0.1", "X-Forwarded-For", nil, true},
		{"private", "10.0.0.5", "X-Real-IP", nil, true},
		{"mapped loopback", "::ffff:127.0.0.1", "X-Forwarded-For", nil, true},
		{"public", "203.0.113.9", "X-Forwarded-For", nil, false},
		{"no forwarding header", "127.0.0.1", "", nil, false},
		{"trusted proxy", "127.0.0.1", "X-Forwarded-For", []string{"127.0.0.1"}, false},
	} {
		handlers.ProxyNotTrusted.Store(false)
		cfg := &config.Config{}
		cfg.Server.TrustedProxies = tc.trusted
		app := fiber.New()
		app.Use(clientIPMiddleware(clientIPPolicy(cfg)))
		app.Get("/ip", func(c fiber.Ctx) error { return c.SendString(c.IP()) })

		var req fasthttp.Request
		req.SetRequestURI("http://cp/ip")
		if tc.header != "" {
			req.Header.Set(tc.header, "198.51.100.1")
		}
		var fctx fasthttp.RequestCtx
		fctx.Init(&req, &net.TCPAddr{IP: net.ParseIP(tc.peer), Port: 40000}, nil)
		app.Handler()(&fctx)

		if got := handlers.ProxyNotTrusted.Load(); got != tc.want {
			t.Errorf("%s: noted %v, want %v", tc.name, got, tc.want)
		}
		// Without a trusted proxy the header never becomes the client address.
		if tc.trusted == nil && string(fctx.Response.Body()) != net.ParseIP(tc.peer).String() {
			t.Errorf("%s: c.IP() = %q", tc.name, fctx.Response.Body())
		}
	}
}

func TestDBOnlyAdministratorsAreToldOfTheUntrustedProxy(t *testing.T) {
	f := newDBFixture(t)
	// Other tests of this package send forwarding headers from loopback.
	handlers.ProxyNotTrusted.Store(false)
	t.Cleanup(func() { handlers.ProxyNotTrusted.Store(false) })
	if _, err := f.repo.DB.Exec(context.Background(), `UPDATE users SET role = 'admin' WHERE id = $1`, f.userIDs["owner"]); err != nil {
		t.Fatal(err)
	}
	told := func(as string) any {
		t.Helper()
		r := call(t, f.app, fiber.MethodGet, "/api/me", f.tokens[as], nil)
		if r.status != fiber.StatusOK {
			t.Fatalf("%s: %d %s", as, r.status, r.raw)
		}
		return r.body["proxy_not_trusted"]
	}
	if got := told("owner"); got != nil {
		t.Errorf("an administrator before any forwarded request: %v", got)
	}
	handlers.ProxyNotTrusted.Store(true)
	if got := told("owner"); got != true {
		t.Errorf("an administrator: %v, want true", got)
	}
	if got := told("memberA"); got != nil {
		t.Errorf("a user: %v, want no member", got)
	}
}
