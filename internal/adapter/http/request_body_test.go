package httpadapter

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
)

// serve runs the application on a port of its own, as app.Test ends a request by itself.
func serve(t *testing.T, app *fiber.App) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(l, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	return l.Addr().String()
}

// send writes a request as it is and returns the answer, or nil when none comes in time. The
// connection stays open.
func send(t *testing.T, addr, request string, within time.Duration) *http.Response {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(within))
	// The server may answer and close before it has everything.
	_, _ = io.WriteString(c, request)
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return nil
	}
	return r
}

func request(method, path, headers, body string) string {
	return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: dash.test\r\nContent-Type: application/json\r\n%s\r\n%s", method, path, headers, body)
}

// Each route is sent 9 KB of a body of 1 MB. A caller it does not know gets an answer at once.
func TestNoRouteWaitsForABodyBeforeTheCallerIsKnown(t *testing.T) {
	app := newTestFiberApp(t)
	addr := serve(t, app)
	part := strings.Repeat(" ", 9<<10)
	routes := 0
	for _, r := range app.GetRoutes(true) {
		switch r.Method {
		case fiber.MethodPost, fiber.MethodPut, fiber.MethodPatch, fiber.MethodDelete:
		default:
			continue
		}
		routes++
		path := strings.NewReplacer(":", "", "*", "x").Replace(r.Path)
		for _, headers := range []string{"Content-Length: 1000000\r\n", "Transfer-Encoding: chunked\r\n", "Content-Length: 1000000\r\nAuthorization: Bearer wrong\r\n"} {
			body := part
			if strings.HasPrefix(headers, "Transfer") {
				body = fmt.Sprintf("%x\r\n%s", 1_000_000, part)
			}
			a := send(t, addr, request(r.Method, path, headers, body), 5*time.Second)
			if a != nil {
				_ = a.Body.Close()
			}
			if a == nil {
				t.Errorf("%s %s waits for the body (%q)", r.Method, path, headers)
			} else if a.StatusCode < 400 || a.StatusCode >= 500 {
				t.Errorf("%s %s answers %d (%q)", r.Method, path, a.StatusCode, headers)
			}
		}
	}
	if routes < 100 {
		t.Fatalf("only %d routes were tried", routes)
	}
}

func TestBodiesArriveWholeAndWithinTheirLimits(t *testing.T) {
	addr := serve(t, newTestFiberApp(t))
	login := `{"email":"someone@example.test","password":"` + strings.Repeat("x", 3000) + `"}`
	bearer := "Authorization: Bearer " + adminToken(t) + "\r\n"
	chunked := func(s string) string { return fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(s), s) }
	length := func(n int) string { return fmt.Sprintf("Content-Length: %d\r\n", n) }
	bad := `{"email":` + strings.Repeat(" ", 3<<20)
	for name, c := range map[string]struct {
		request string
		want    int
	}{
		// 401: the body was read, and there is no such user.
		"login":                     {request("POST", "/api/login", length(len(login)), login), 401},
		"login in chunks":           {request("POST", "/api/login", "Transfer-Encoding: chunked\r\n", chunked(login)), 401},
		"login that is not JSON":    {request("POST", "/api/login", length(8000), strings.Repeat("x", 8000)), 400},
		"long login":                {request("POST", "/api/login", length(9000), strings.Repeat(" ", 9000)), 413},
		"long login in chunks":      {request("POST", "/api/login", "Transfer-Encoding: chunked\r\n", chunked(strings.Repeat(" ", 9000))), 413},
		"compressed login":          {request("POST", "/api/login", length(len(login))+"Content-Encoding: gzip\r\n", login), 415},
		"signed in, 3 MB":           {request("PUT", "/api/me", bearer+length(len(bad)), bad), 400},
		"signed in, 3 MB in chunks": {request("PUT", "/api/me", bearer+"Transfer-Encoding: chunked\r\n", chunked(bad)), 400},
		"signed in, over the limit": {request("PUT", "/api/me", bearer+length(5<<20), strings.Repeat(" ", 9000)), 413},
	} {
		a := send(t, addr, c.request, 20*time.Second)
		if a != nil {
			_ = a.Body.Close()
		}
		if a == nil || a.StatusCode != c.want {
			t.Errorf("%s: %+v, want %d", name, a, c.want)
		}
	}
}

func TestBodyRoomIsShared(t *testing.T) {
	const part = 4 << 20
	var r bodyRoom
	got := func(caller string) (n int) {
		for r.take(caller, part) {
			n++
		}
		return n
	}
	if n := got("a"); n != 8 {
		t.Errorf("one caller gets %d of 16 parts", n)
	}
	if n := got("b"); n != 4 {
		t.Errorf("the next one gets %d", n)
	}
	for range 8 {
		r.give("a", part)
	}
	for range 4 {
		r.give("b", part)
	}
	if r.all != 0 || len(r.byCaller) != 0 {
		t.Errorf("%d bytes of %v left", r.all, r.byCaller)
	}
}
