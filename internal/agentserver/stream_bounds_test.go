package agentserver

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
)

// bufconn peers have no IP address.
const e2eAddressKey = "address\x00" + e2eCred + "\x00"

// Stream refuses past each bound: per credential and address before the Hello, per agent after it.
func TestStreamAppliesItsBounds(t *testing.T) {
	agent := agentStreamKey(context.Background(), e2eCred, &agentv1.Hello{Hostname: "edge-host", AgentName: e2eAgent})
	for name, full := range map[string]struct {
		key            string
		open, inMinute int
	}{
		"credential": {e2eCred, maxStreamsPerCredential, maxConnectsPerCredentialInMinute},
		"address":    {e2eAddressKey, maxStreamsPerCredential, maxConnectsPerCredentialInMinute},
		"agent":      {agent, maxStreamsPerAgent, maxConnectsPerAgentMinute},
	} {
		t.Run(name, func(t *testing.T) {
			env := newE2EEnv(t)
			for range full.open {
				if _, ok := env.s.admit(full.key, "", full.open, full.inMinute, time.Now()); !ok {
					t.Fatal("refused below the bound")
				}
			}
			st, cancel := openHello(t, env.dial(t, &env.pki.clientCert), e2eAgent)
			defer cancel()
			if code := streamEndCode(t, st); code != codes.ResourceExhausted {
				t.Fatalf("stream past the bound: %v, want ResourceExhausted", code)
			}
		})
	}
}

// A stream whose Hello is refused costs the fleet's bound nothing, so that the fleet can return
// within the minute. It counts for its address.
func TestRefusedHelloCountsForItsAddressOnly(t *testing.T) {
	env := newE2EEnv(t)
	client := env.dial(t, &env.pki.clientCert)
	counted := func(key string) int {
		env.s.liveMu.Lock()
		defer env.s.liveMu.Unlock()
		return env.s.connects[key].n
	}
	for range 3 {
		st, cancel := openHello(t, client, "not-registered")
		if code := streamEndCode(t, st); code != codes.PermissionDenied {
			t.Fatalf("unknown agent: %v", code)
		}
		cancel()
	}
	if credential, address := counted(e2eCred), counted(e2eAddressKey); credential != 0 || address != 3 {
		t.Fatalf("after refused Hellos: %d for the credential and %d for the address, want 0 and 3", credential, address)
	}
	st, cancel := openHello(t, client, e2eAgent)
	defer cancel()
	recvWithin(t, st, 5*time.Second) // Welcome
	if credential, address := counted(e2eCred), counted(e2eAddressKey); credential != 1 || address != 3 {
		t.Fatalf("after an accepted one: %d for the credential and %d for the address, want 1 and 3", credential, address)
	}
	cancel()
	waitUntil(t, "stream closed", func() bool {
		env.s.liveMu.Lock()
		defer env.s.liveMu.Unlock()
		return env.s.connects[e2eCred].open == 0
	})
	if credential := counted(e2eCred); credential != 1 {
		t.Fatalf("after it closed: %d for the credential, want the accepted stream still counted", credential)
	}
}

// Refused streams of one IPv6 /64 count together, IPv4 addresses one by one.
func TestAddressStreamKey(t *testing.T) {
	key := func(addr string) string {
		ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))})
		return addressStreamKey(ctx, e2eCred)
	}
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"[2001:db8:1:2::1]:1", "[2001:db8:1:2:ffff:ffff:ffff:ffff]:2", true},
		{"[2001:db8:1:2::1]:1", "[2001:db8:1:3::1]:1", false},
		{"192.0.2.1:1", "192.0.2.2:1", false},
		{"[::ffff:192.0.2.1]:1", "[::ffff:192.0.2.2]:1", false},
	} {
		if got := key(tc.a) == key(tc.b); got != tc.same {
			t.Errorf("%s and %s: same key %t, want %t", tc.a, tc.b, got, tc.same)
		}
	}
}

// A stream that sends no Hello ends after the time an agent has for it and holds nothing any more.
// One that sent its Hello stays open.
func TestStreamWithoutHelloEnds(t *testing.T) {
	env := newE2EEnv(t)
	env.s.helloTimeout = 300 * time.Millisecond
	client := env.dial(t, &env.pki.clientCert)
	agent, cancelAgent := openHello(t, client, e2eAgent)
	defer cancelAgent()
	recvWithin(t, agent, 5*time.Second) // Welcome

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	silent, err := client.Stream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if code := streamEndCode(t, silent); code != codes.DeadlineExceeded {
		t.Fatalf("stream without a Hello: %v, want DeadlineExceeded", code)
	}
	waitUntil(t, "only the agent's stream held", func() bool {
		env.s.liveMu.Lock()
		defer env.s.liveMu.Unlock()
		return env.s.connects[e2eCred].open == 1 && len(env.s.live[e2eCred]) == 1
	})
	time.Sleep(2 * env.s.helloTimeout)
	if len(env.s.Connections(e2eProject)) != 1 {
		t.Fatal("the stream of the agent ended")
	}
}
