package agentserver

import (
	"context"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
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
}
