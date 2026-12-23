package httpadapter

import (
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// A handler hands an id from the path to a goroutine that runs after the answer: the next request
// on the same connection must not change it.
func TestRequestStringsOutliveTheHandler(t *testing.T) {
	app := fiber.New(newTestFiberApp(t).Config())
	seen := make(chan [3]string, 2)
	app.Get("/projects/:id", func(c fiber.Ctx) error {
		seen <- [3]string{c.Params("id"), c.Query("agent"), c.Get("X-Note")}
		return nil
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	t.Cleanup(func() {
		_ = app.Shutdown()
		<-done
	})

	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1}}
	t.Cleanup(client.CloseIdleConnections)
	get := func(value string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+ln.Addr().String()+"/projects/"+value+"?agent="+value, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Note", value)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}
	get("first")
	kept := <-seen
	get("other")
	<-seen
	if want := [3]string{"first", "first", "first"}; kept != want {
		t.Fatalf("path, query and header of the first request read %q after the second, want %q", kept, want)
	}
}
