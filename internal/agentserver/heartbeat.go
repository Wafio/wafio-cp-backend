package agentserver

import (
	"log"
	"sync"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// heartbeatMinInterval is the shortest time between two heartbeat writes of one stream. A heartbeat
// that arrives sooner waits, newer ones replace it, and the newest is written when the interval or the
// stream ends. The agent chooses how often it sends, so a write per message would have no bound.
const heartbeatMinInterval = 5 * time.Second

// maxHostInfoBytes: an agent's HostInfo is about 1 kB, it lists no interfaces or containers.
const maxHostInfoBytes = 64 << 10

// trimHeartbeat cuts hb down to what gets written, before it is held: a message may be as large as
// the receive limit.
func (ss *streamSession) trimHeartbeat(hb *agentv1.Heartbeat) {
	if n := len(hb.HostInfoJson); n > maxHostInfoBytes {
		if !ss.hostInfoIgnored {
			ss.hostInfoIgnored = true
			log.Printf("[agentserver] host info of %d bytes ignored project=%s name=%q", n, ss.h.projectID, ss.h.agentName)
		}
		hb.HostInfoJson = nil
	}
	hb.BundleSource = bundleSource(hb.BundleSource)
	hb.ProtoReflect().SetUnknown(nil)
}

type heartbeatWriter struct {
	mu sync.Mutex
	// Kept apart: a Ping reply carries no HostInfo and must not erase the one still waiting.
	hostInfo []byte
	health   *agentv1.Heartbeat
	waiting  chan struct{} // holds one token while a heartbeat is not written
}

func newHeartbeatWriter() *heartbeatWriter {
	return &heartbeatWriter{waiting: make(chan struct{}, 1)}
}

// note records hb and never blocks.
func (w *heartbeatWriter) note(hb *agentv1.Heartbeat) {
	w.mu.Lock()
	if info := hb.GetHostInfoJson(); len(info) > 0 {
		w.hostInfo = info
	}
	if _, ok := wafHealthFromHeartbeat(hb); ok {
		w.health = hb
	}
	w.mu.Unlock()
	select {
	case w.waiting <- struct{}{}:
	default:
	}
}

func (w *heartbeatWriter) take() ([]byte, *agentv1.Heartbeat) {
	w.mu.Lock()
	defer w.mu.Unlock()
	hostInfo, health := w.hostInfo, w.health
	w.hostInfo, w.health = nil, nil
	return hostInfo, health
}

// run calls write for what was noted until done is closed, at most once per interval.
func (w *heartbeatWriter) run(done <-chan struct{}, interval time.Duration, write func([]byte, *agentv1.Heartbeat)) {
	for {
		select {
		case <-w.waiting:
			write(w.take())
			select {
			case <-time.After(interval):
			case <-done:
			}
		case <-done:
			select {
			case <-w.waiting:
				write(w.take())
			default:
			}
			return
		}
	}
}

// writeHeartbeats is the stream's heartbeat goroutine. A revoked stream writes nothing more.
func (ss *streamSession) writeHeartbeats(done <-chan struct{}, live *liveStream) {
	interval := ss.s.heartbeatInterval
	if interval <= 0 {
		interval = heartbeatMinInterval
	}
	ss.beats.run(done, interval, func(hostInfo []byte, health *agentv1.Heartbeat) {
		if !live.isRevoked() && !live.hostRevokedNow() {
			ss.writeHeartbeat(hostInfo, health)
		}
	})
}

func (ss *streamSession) writeHeartbeat(hostInfo []byte, health *agentv1.Heartbeat) {
	defer recoverPanic("heartbeat")
	h := ss.h
	// Heartbeats keep agents.last_seen (and hosts.last_seen) fresh
	// so the dashboard online indicator stays green.
	ss.touchLive()
	// When the agent includes a HostInfo snapshot, persist it so
	// the dashboard's Host Info tab stays current.
	if len(hostInfo) > 0 {
		ss.s.storeAgentHostInfo(h.projectID, h.agentName, h.agentKind, hostInfo)
	}
	// WAF agents report inspection-health counters (panics, partial
	// coverage, parse budget) for the WAF Agents page.
	if h.ebpfAgentID != "" || health == nil {
		return
	}
	ss.s.storeWAFHealth(h.projectID, h.agentName, health)
	// Bundle provenance is stored with the health counters
	// (migration 000099) and logged when it changes. Only the
	// sanitized value is logged: the raw field is agent-sent text
	// of any length and content.
	if src := bundleSource(health.BundleSource); src != nil && *src != ss.lastBundleSource {
		ss.lastBundleSource = *src
		log.Printf("[agentserver] agent bundle source=%q generation=%d project=%s name=%q",
			ss.lastBundleSource, health.GetBundleGeneration(), h.projectID, h.agentName)
	}
}
