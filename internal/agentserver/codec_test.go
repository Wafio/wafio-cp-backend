package agentserver

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

func TestExactCodecKeepsNoMoreThanTheMessage(t *testing.T) {
	codec := newExactCodec()
	for _, size := range []int{100, 40 << 10, 600 << 10, 2 << 20} {
		data, err := codec.Marshal(&agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{BundleJson: make([]byte, size)}}})
		if err != nil {
			t.Fatal(err)
		}
		// A large allocation is rounded up to whole pages.
		if held := cap(data[0].ReadOnlyData()); len(data) != 1 || held > data.Len()+16<<10 {
			t.Errorf("%d buffers, %d bytes held for a message of %d", len(data), held, data.Len())
		}
		got := &agentv1.ServerMessage{}
		if err := codec.Unmarshal(data, got); err != nil || len(got.GetBundle().GetBundleJson()) != size {
			t.Fatalf("round trip of %d: %v", size, err)
		}
		data.Free()
	}
}

// Agents that stop reading, a 40 KiB bundle waiting for each: the server holds about that much for
// each, not a 1 MiB buffer.
func TestStalledAgentsHoldNoMoreThanWasSent(t *testing.T) {
	env := newE2EEnv(t)
	env.loader.set(1, `{"routes":[{"host":"`+strings.Repeat("a", 40<<10)+`"}]}`)
	const agents = 50
	for i := range agents {
		st, err := env.dial(t, &env.pki.clientCert, grpc.WithInitialWindowSize(65535)).Stream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Hello{Hello: &agentv1.Hello{
			AgentName: e2eAgent, AgentKind: "waf", Hostname: strconv.Itoa(i), AgentVersion: "test",
		}}}); err != nil {
			t.Fatal(err)
		}
		recvWithin(t, st, 5*time.Second) // Welcome; the bundle after it is left unread
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC() // twice empties the buffer pools
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	env.s.PushBundleToProject(e2eProject) // a second bundle, which no window has room for
	if held := heap() - before; held > 20<<20 {
		t.Errorf("%d MiB held for %d agents with one bundle each waiting", held>>20, agents)
	}
}
