package agentserver

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// ended reports whether the other side ends c within d.
func ended(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := io.Copy(io.Discard, c)
	return !errors.Is(err, os.ErrDeadlineExceeded)
}

func TestAnAgentConnectsBesideUnfinishedHandshakes(t *testing.T) {
	env := newE2EEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- env.s.Serve(ctx, ln, BuildTLSConfig(NewCertProvider(env.pki.serverCert), env.pki.pool))
	}()
	defer func() { cancel(); <-served }()

	const more = 40
	conns := make([]net.Conn, handshakesByAddress+more)
	for i := range conns {
		if conns[i], err = net.Dial("tcp", ln.Addr().String()); err != nil {
			t.Fatal(err)
		}
		defer conns[i].Close()
		// The start of a greeting that says it is long: the server waits for the rest.
		if _, err := conns[i].Write(greeting(100)); err != nil {
			t.Fatal(err)
		}
	}

	var sent atomic.Int64
	cfg := &tls.Config{RootCAs: env.pki.pool, ServerName: "localhost", MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{env.pki.clientCert}}
	agent, err := grpc.NewClient("passthrough:///"+ln.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)),
		grpc.WithContextDialer(func(ctx context.Context, address string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
			return &countedConn{Conn: c, sent: &sent}, err
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	st, stop := openHello(t, agentv1.NewAgentControlClient(agent), e2eAgent)
	defer stop()
	recvWithin(t, st, 5*time.Second)
	if n := sent.Load(); n > handshakeBytes/2 {
		t.Errorf("an agent sent %d bytes until its first message; the bound of %d is too near", n, handshakeBytes)
	}

	// One more made room for the agent.
	var gone atomic.Int64
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() {
			if ended(c, time.Second) {
				gone.Add(1)
			}
		})
	}
	if wg.Wait(); gone.Load() != more+1 {
		t.Errorf("%d connections made room, want %d", gone.Load(), more+1)
	}
}

func TestAHandshakeOfManyBytesEnds(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	pki := newE2EPKI(t)
	done := make(chan error, 1)
	limited := newLimitedHandshakes(credentials.NewTLS(BuildTLSConfig(NewCertProvider(pki.serverCert), pki.pool)))
	go func() { _, _, err := limited.ServerHandshake(server); done <- err }()
	go func() { _, _ = client.Write(greeting(60000)) }()
	go func() { _, _ = io.Copy(io.Discard, client) }()
	select {
	case err := <-done:
		if !errors.Is(err, errHandshakeBytes) {
			t.Errorf("ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("the server still waits for the rest")
	}
}

func TestTheAddressWithMostUnfinishedHandshakesMakesRoom(t *testing.T) {
	o := newOpenHandshakes()
	o.showedCertificate("198.51.100.7")
	add := func(address string) *closeNoted {
		c := &closeNoted{}
		o.add(&handshake{Conn: c, address: address})
		return c
	}
	known := add("198.51.100.7")
	knownToo := add("198.51.100.7")
	stranger := add("198.51.100.1")
	busy := add("203.0.113.9")
	add("203.0.113.9")
	first := add("192.0.2.0")
	for i := len(o.inOrder); i < handshakesAtOnce; i++ {
		add(fmt.Sprint("other ", i))
	}
	if add("new"); !busy.closed || stranger.closed {
		t.Errorf("full: the address with two made room %v, the older one with one %v", busy.closed, stranger.closed)
	}
	// Now every other address has one.
	if add("newer"); !stranger.closed || first.closed {
		t.Errorf("one each: the oldest made room %v, a newer one %v", stranger.closed, first.closed)
	}
	for i := range 2 * handshakesAtOnce {
		add(fmt.Sprint("flood ", i))
	}
	if known.closed || knownToo.closed {
		t.Error("the address of an agent made room for a flood from others")
	}
	if len(o.inOrder) != handshakesAtOnce {
		t.Errorf("%d open, want %d", len(o.inOrder), handshakesAtOnce)
	}
	for len(o.inOrder) > 0 {
		o.remove(o.inOrder[0])
	}
	if len(o.byAddress) != 0 {
		t.Errorf("%d addresses are still counted", len(o.byAddress))
	}
}

// greeting returns the first n bytes of a client greeting that says it has 60,000, in TLS records.
func greeting(n int) []byte {
	body := make([]byte, n)
	copy(body, []byte{1, 0, 60000 >> 8, 60000 & 0xff})
	var out []byte
	for len(body) > 0 {
		part := body[:min(len(body), 1<<14)]
		out = binary.BigEndian.AppendUint16(append(out, 22, 3, 1), uint16(len(part)))
		out, body = append(out, part...), body[len(part):]
	}
	return out
}

type countedConn struct {
	net.Conn
	sent *atomic.Int64
}

func (c *countedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Add(int64(n))
	return n, err
}

type closeNoted struct {
	net.Conn
	closed bool
}

func (c *closeNoted) Close() error { c.closed = true; return nil }
