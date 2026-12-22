package agentserver

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func healthBeat(panics uint64, hostInfo string) *agentv1.Heartbeat {
	return &agentv1.Heartbeat{EnginePanicsTotal: proto.Uint64(panics), HostInfoJson: []byte(hostInfo)}
}

type heartbeatWrite struct {
	hostInfo string
	panics   uint64
}

// An oversized HostInfo is ignored and logged once; nothing else of a message is held.
func TestTrimHeartbeat(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	ss := &streamSession{h: &streamHandle{projectID: e2eProject, agentName: e2eAgent}}
	for range 3 {
		hb := healthBeat(1, strings.Repeat("x", maxHostInfoBytes+1))
		hb.BundleSource = proto.String(strings.Repeat("y", 1<<20))
		hb.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 1000, protowire.BytesType), strings.Repeat("z", 1<<20)))
		ss.trimHeartbeat(hb)
		if size := proto.Size(hb); size > 100 {
			t.Fatalf("%d bytes held", size)
		}
	}
	if n := strings.Count(logged.String(), "ignored"); n != 1 {
		t.Fatalf("logged %d times, want 1", n)
	}
	largest := healthBeat(1, strings.Repeat("x", maxHostInfoBytes))
	ss.trimHeartbeat(largest)
	if len(largest.HostInfoJson) != maxHostInfoBytes {
		t.Fatal("a HostInfo at the limit was dropped")
	}
}

// runHeartbeatWriter runs w and returns its writes and a func that ends it and waits.
func runHeartbeatWriter(w *heartbeatWriter, interval time.Duration) (<-chan heartbeatWrite, func()) {
	writes := make(chan heartbeatWrite, 16)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		w.run(done, interval, func(info []byte, hb *agentv1.Heartbeat) {
			writes <- heartbeatWrite{string(info), hb.GetEnginePanicsTotal()}
		})
	}()
	return writes, func() { close(done); <-stopped }
}

func nextWrite(t *testing.T, writes <-chan heartbeatWrite) heartbeatWrite {
	t.Helper()
	select {
	case w := <-writes:
		return w
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat not written")
		return heartbeatWrite{}
	}
}

// The first heartbeat is written at once; a burst inside the interval adds one write of the newest
// values, and keeps HostInfo that a later heartbeat did not carry.
func TestHeartbeatWriterCoalescesABurst(t *testing.T) {
	w := newHeartbeatWriter()
	writes, stop := runHeartbeatWriter(w, time.Hour)

	w.note(healthBeat(1, "first"))
	if got := nextWrite(t, writes); got != (heartbeatWrite{"first", 1}) {
		t.Fatalf("first write = %+v", got)
	}
	w.note(healthBeat(2, "newer"))
	for i := uint64(3); i <= 10_000; i++ {
		w.note(healthBeat(i, ""))
	}
	select {
	case got := <-writes:
		t.Fatalf("written inside the interval: %+v", got)
	case <-time.After(50 * time.Millisecond):
	}
	stop()
	if got := nextWrite(t, writes); got != (heartbeatWrite{"newer", 10_000}) {
		t.Fatalf("held write = %+v", got)
	}
	if len(writes) != 0 {
		t.Fatalf("%d extra writes", len(writes))
	}
}

// Heartbeats further apart than the interval are each written, and a held one is written when the
// interval ends, without waiting for the stream to end.
func TestHeartbeatWriterKeepsNormalCadence(t *testing.T) {
	w := newHeartbeatWriter()
	writes, stop := runHeartbeatWriter(w, 20*time.Millisecond)
	defer stop()

	for i := uint64(1); i <= 3; i++ {
		w.note(healthBeat(i, "info"))
		if got := nextWrite(t, writes); got != (heartbeatWrite{"info", i}) {
			t.Fatalf("write %d = %+v", i, got)
		}
		time.Sleep(40 * time.Millisecond)
	}
	w.note(healthBeat(4, ""))
	nextWrite(t, writes)
	w.note(healthBeat(5, ""))
	if got := nextWrite(t, writes); got.panics != 5 {
		t.Fatalf("held write = %+v", got)
	}
}

// A burst over a real stream costs one write at once and one for the newest values when the stream
// closes; a revoked stream writes nothing more.
func TestHeartbeatBurstOnAStream(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		env := newE2EEnv(t)
		env.s.heartbeatInterval = time.Hour
		st, cancel := openHello(t, env.dial(t, &env.pki.clientCert), e2eAgent)
		defer cancel()
		send := func(panics uint64) {
			t.Helper()
			if err := st.Send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: healthBeat(panics, "")}}); err != nil {
				t.Fatal(err)
			}
		}
		stored := func() (n int, newest int64) {
			env.health.mu.Lock()
			defer env.health.mu.Unlock()
			if n = len(env.health.calls); n > 0 {
				newest = *env.health.calls[n-1].h.EnginePanicsTotal
			}
			return n, newest
		}

		send(1)
		waitUntil(t, "first heartbeat stored", func() bool { n, _ := stored(); return n == 1 })
		for i := uint64(2); i <= 500; i++ {
			send(i)
		}
		if revoke {
			env.creds.remove(env.pki.clientFP)
			env.s.DisconnectCredential(e2eCred)
			if code := streamEndCode(t, st); code != codes.Unauthenticated {
				t.Fatalf("revoked stream ended with %v", code)
			}
			time.Sleep(100 * time.Millisecond)
			if n, _ := stored(); n != 1 {
				t.Fatalf("revoked stream stored %d writes, want 1", n)
			}
			continue
		}
		if err := st.CloseSend(); err != nil {
			t.Fatal(err)
		}
		waitUntil(t, "newest heartbeat stored", func() bool { _, v := stored(); return v == 500 })
		if n, _ := stored(); n != 2 {
			t.Fatalf("%d writes for 500 heartbeats, want 2", n)
		}
	}
}
