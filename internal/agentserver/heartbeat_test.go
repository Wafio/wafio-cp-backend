package agentserver

import (
	"bytes"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func healthBeat(panics uint64, hostInfo string) *agentv1.Heartbeat {
	return &agentv1.Heartbeat{EnginePanicsTotal: proto.Uint64(panics), HostInfoJson: []byte(hostInfo)}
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

type written struct {
	stream, hostInfo string
	panics           uint64
}

// recorder is a stream's write func that reports what it was given.
func recorder(writes chan written, stream string) heartbeatWrite {
	return func(info []byte, hb *agentv1.Heartbeat) {
		writes <- written{stream, string(info), hb.GetEnginePanicsTotal()}
	}
}

func nextWrite(t *testing.T, writes <-chan written) written {
	t.Helper()
	select {
	case w := <-writes:
		return w
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat not written")
		return written{}
	}
}

func heldKeys(q *heartbeatWrites) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// The first heartbeat of an agent is written at once. A burst from two streams adds one write, by the
// stream that sent last, of the newest values, keeping a HostInfo that later heartbeats did not carry.
// The key is dropped after a quiet interval.
func TestHeartbeatWritesCoalescePerAgent(t *testing.T) {
	var q heartbeatWrites
	writes := make(chan written, 16)
	note := func(stream, info string, panics uint64) {
		var hostInfo []byte
		if info != "" {
			hostInfo = []byte(info)
		}
		q.note("agent", 200*time.Millisecond, hostInfo, healthBeat(panics, ""), recorder(writes, stream))
	}

	start := time.Now()
	note("first", "old", 1)
	if got := nextWrite(t, writes); got != (written{"first", "old", 1}) {
		t.Fatalf("first write = %+v", got)
	}
	note("first", "newer", 2)
	for i := uint64(3); i <= 10_000; i++ {
		note("second", "", i)
	}
	if got := nextWrite(t, writes); got != (written{"second", "newer", 10_000}) {
		t.Fatalf("held write = %+v", got)
	}
	if took := time.Since(start); took < 200*time.Millisecond {
		t.Fatalf("written again after %s", took)
	}
	waitUntil(t, "quiet key dropped", func() bool { return heldKeys(&q) == 0 })
	if len(writes) != 0 {
		t.Fatalf("%d extra writes", len(writes))
	}
}

// Heartbeats further apart than the interval are each written at once.
func TestHeartbeatWritesKeepNormalCadence(t *testing.T) {
	var q heartbeatWrites
	writes := make(chan written, 16)
	for i := uint64(1); i <= 3; i++ {
		q.note("agent", 20*time.Millisecond, []byte("info"), healthBeat(i, ""), recorder(writes, "s"))
		if got := nextWrite(t, writes); got != (written{"s", "info", i}) {
			t.Fatalf("write %d = %+v", i, got)
		}
		waitUntil(t, "quiet key dropped", func() bool { return heldKeys(&q) == 0 })
	}
}

// Many streams of one agent, opened again and again, cost one write per interval between them, and the
// newest values are written although their stream has closed.
func TestHeartbeatStreamsOfOneAgentShareAWriter(t *testing.T) {
	const interval = 500 * time.Millisecond
	env := newE2EEnv(t)
	env.s.heartbeatInterval = interval
	client := env.dial(t, &env.pki.clientCert)
	start := time.Now()
	var last uint64
	for range 3 {
		for range 8 {
			st, cancel := openHello(t, client, e2eAgent)
			for range 20 {
				last++
				sendBeat(t, st, last)
			}
			if err := st.CloseSend(); err != nil {
				t.Fatal(err)
			}
			streamEndCode(t, st) // the server has read every message
			cancel()
		}
		if n := heldKeys(&env.s.heartbeats); n > 2 {
			t.Fatalf("%d keys held for one agent, want the heartbeat and the touch", n)
		}
	}
	waitUntil(t, "newest heartbeat stored", func() bool { _, v := storedHealth(env); return v == int64(last) })
	n, _ := storedHealth(env)
	if most := 2 + int(time.Since(start)/interval); n > most {
		t.Fatalf("%d writes for %d heartbeats, want at most %d", n, last, most)
	}
}

// The agents of one host share one write of its row, however many note it.
func TestHeartbeatAgentsOfOneHostShareAWrite(t *testing.T) {
	s := &Server{Repo: &repository.Repository{Host: &repository.HostRepo{}}}
	var writes atomic.Int32
	hold := make(chan struct{})
	revoked := func() bool { // runs once per write, and keeps the zero HostRepo unused
		writes.Add(1)
		<-hold
		return true
	}
	for range 50 {
		s.noteHostTouch("p", "h", time.Millisecond, revoked)
	}
	waitUntil(t, "first write", func() bool { return writes.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if n := writes.Load(); n != 1 {
		t.Fatalf("%d writes at once, want 1", n)
	}
	close(hold)
	waitUntil(t, "quiet key dropped", func() bool { return heldKeys(&s.heartbeats) == 0 })
	if n := writes.Load(); n > 2 {
		t.Fatalf("%d writes for 50 notes, want at most 2", n)
	}
}

// What a revoked stream still holds is not written.
func TestHeartbeatOfARevokedStreamIsNotWritten(t *testing.T) {
	env := newE2EEnv(t)
	env.s.heartbeatInterval = 500 * time.Millisecond
	st, cancel := openHello(t, env.dial(t, &env.pki.clientCert), e2eAgent)
	defer cancel()
	sendBeat(t, st, 1)
	waitUntil(t, "first heartbeat stored", func() bool { n, _ := storedHealth(env); return n == 1 })
	for i := uint64(2); i <= 100; i++ {
		sendBeat(t, st, i)
	}
	env.creds.remove(env.pki.clientFP)
	env.s.DisconnectCredential(e2eCred)
	if code := streamEndCode(t, st); code != codes.Unauthenticated {
		t.Fatalf("revoked stream ended with %v", code)
	}
	waitUntil(t, "quiet key dropped", func() bool { return heldKeys(&env.s.heartbeats) == 0 })
	if n, _ := storedHealth(env); n != 1 {
		t.Fatalf("revoked stream stored %d writes, want 1", n)
	}
}

func sendBeat(t *testing.T, st agentv1.AgentControl_StreamClient, panics uint64) {
	t.Helper()
	if err := st.Send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: healthBeat(panics, "")}}); err != nil {
		t.Fatal(err)
	}
}

// storedHealth is how many health writes reached the store and the newest value.
func storedHealth(env *e2eEnv) (n int, newest int64) {
	env.health.mu.Lock()
	defer env.health.mu.Unlock()
	if n = len(env.health.calls); n > 0 {
		newest = *env.health.calls[n-1].h.EnginePanicsTotal
	}
	return n, newest
}

// Many notes of one key while its write waits are one write.
func TestTouchesCoalesce(t *testing.T) {
	var q Touches
	var writes atomic.Int32
	for range 100 {
		q.Note("agent", func() { writes.Add(1) })
	}
	time.Sleep(200 * time.Millisecond)
	if n := writes.Load(); n < 1 || n > 2 {
		t.Fatalf("%d writes, want the first and none until the interval is over", n)
	}
}
