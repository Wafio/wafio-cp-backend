package httpadapter

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
)

// The server hands a request over with at most the first 8 KiB of its body. What follows is read by
// one of the two middlewares below, after the caller is known. Every route that takes a body stands
// behind one of them (TestNoRouteWaitsForABodyBeforeTheCallerIsKnown).
const (
	// publicBodyLimit is what a caller without a session may send. It is no more than what is read
	// with the head, so these callers share no memory that one of them could use up.
	publicBodyLimit = 8 << 10
	// publicBodyTime is how long the rest of such a body may take.
	publicBodyTime = 10 * time.Second
	// bodyRoomSize is what the bodies of signed-in users and hosts take together.
	bodyRoomSize = 64 << 20
	// bodyRoomWait is how long a request waits for room.
	bodyRoomWait = 10 * time.Second
)

// bodyRoom counts the bodies that are held.
type bodyRoom struct {
	mu       sync.Mutex
	all      int
	byCaller map[string]int
}

// take reserves n bytes. A caller holds no more than what is left free, so that there is always room
// for the next one.
func (r *bodyRoom) take(caller string, n int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byCaller[caller]+n > bodyRoomSize-r.all-n {
		return false
	}
	if r.byCaller == nil {
		r.byCaller = make(map[string]int)
	}
	r.all += n
	r.byCaller[caller] += n
	return true
}

func (r *bodyRoom) give(caller string, n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.all -= n
	if r.byCaller[caller] -= n; r.byCaller[caller] == 0 {
		delete(r.byCaller, caller)
	}
}

// publicBody reads the body of a request that needs no session.
func publicBody(c fiber.Ctx) error {
	if !c.Request().IsBodyStream() {
		return c.Next()
	}
	// A compressed body can be much larger than what was sent.
	if c.Get(fiber.HeaderContentEncoding) != "" {
		return fiber.ErrUnsupportedMediaType
	}
	if err := c.RequestCtx().Conn().SetReadDeadline(time.Now().Add(publicBodyTime)); err != nil {
		return err
	}
	if err := readBody(c, publicBodyLimit); err != nil {
		return err
	}
	return c.Next()
}

// knownBody reads the body of a request whose session or host key was accepted, within the shared
// room.
func (r *bodyRoom) knownBody(c fiber.Ctx) error {
	n := c.Request().Header.ContentLength()
	if !c.Request().IsBodyStream() || n == 0 {
		return c.Next()
	}
	limit := c.App().Config().BodyLimit
	if n > limit {
		return fiber.ErrRequestEntityTooLarge
	}
	// The length of a body in chunks is not known, nor is the size that a compressed one grows to.
	if n < 0 || c.Get(fiber.HeaderContentEncoding) != "" {
		n = limit
	}
	if n > publicBodyLimit {
		caller, ok := c.Locals(auth.UserIDKey).(string)
		if !ok {
			caller = c.IP()
		}
		for start := time.Now(); !r.take(caller, n); time.Sleep(50 * time.Millisecond) {
			if time.Since(start) > bodyRoomWait {
				c.Set(fiber.HeaderRetryAfter, "10")
				return fiber.ErrServiceUnavailable
			}
		}
		defer r.give(caller, n)
	}
	if err := readBody(c, limit); err != nil {
		return err
	}
	// The time of the handler starts now, as an upload may have taken most of the first one.
	return requestContext(requestTimeout)(c)
}

// readBody puts the whole body in the request in place of its stream.
func readBody(c fiber.Ctx, limit int) error {
	n := c.Request().Header.ContentLength()
	if n > limit {
		return fiber.ErrRequestEntityTooLarge
	}
	body := bytes.NewBuffer(make([]byte, 0, max(n, 0)+bytes.MinRead))
	if _, err := body.ReadFrom(io.LimitReader(c.Request().BodyStream(), int64(limit)+1)); err != nil {
		var late net.Error
		if errors.As(err, &late) && late.Timeout() {
			return fiber.ErrRequestTimeout
		}
		return fiber.ErrBadRequest
	}
	if body.Len() > limit {
		return fiber.ErrRequestEntityTooLarge
	}
	if body.Len() < n {
		return fiber.ErrBadRequest
	}
	c.Request().SetBodyRaw(body.Bytes())
	return nil
}
