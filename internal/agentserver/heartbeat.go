package agentserver

import (
	"context"
	"log"
	"sync"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// heartbeatMinInterval is the shortest time between two heartbeat writes of one agent, however many
// streams it has or opens. A heartbeat that arrives sooner waits, newer ones replace it, and the
// newest is written when the interval ends, whether or not its stream is still open.
const heartbeatMinInterval = 5 * time.Second

// maxHostInfoBytes: an agent's HostInfo is about 1 kB, it lists no interfaces or containers.
const maxHostInfoBytes = 64 << 10

// heartbeatWrites coalesces writes per key. A key is held from its first note until an interval
// passes with nothing new, so the map holds only what was written within the last interval.
type heartbeatWrites struct {
	mu      sync.Mutex
	pending map[string]*pendingHeartbeat
}

type heartbeatWrite func(hostInfo []byte, health *agentv1.Heartbeat)

// Touches runs last_seen writes apart from their callers, at most once per heartbeatMinInterval and
// key: one that arrives while another waits replaces it, so a flood costs one goroutine and one write
// per key and nothing is lost. The zero value is ready to use.
type Touches struct{ q heartbeatWrites }

// Note never waits for write.
func (t *Touches) Note(key string, write func()) {
	t.q.note(key, heartbeatMinInterval, nil, nil, func([]byte, *agentv1.Heartbeat) { write() })
}

type pendingHeartbeat struct {
	// Kept apart: a Ping reply carries no HostInfo and must not erase the one still waiting.
	hostInfo []byte
	health   *agentv1.Heartbeat
	write    heartbeatWrite // of the stream that noted last; nil: nothing waits
}

// note records what a heartbeat carried and never waits for the database.
func (q *heartbeatWrites) note(key string, interval time.Duration, hostInfo []byte, health *agentv1.Heartbeat, write heartbeatWrite) {
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.pending[key]
	if p == nil {
		if q.pending == nil {
			q.pending = map[string]*pendingHeartbeat{}
		}
		p = &pendingHeartbeat{}
		q.pending[key] = p
		go q.run(key, p, interval) // waits for the lock held here
	}
	if len(hostInfo) > 0 {
		p.hostInfo = hostInfo
	}
	if health != nil {
		p.health = health
	}
	p.write = write
}

func (q *heartbeatWrites) run(key string, p *pendingHeartbeat, interval time.Duration) {
	defer recoverPanic("heartbeat")
	for {
		q.mu.Lock()
		hostInfo, health, write := p.hostInfo, p.health, p.write
		p.hostInfo, p.health, p.write = nil, nil, nil
		if write == nil {
			delete(q.pending, key)
		}
		q.mu.Unlock()
		if write == nil {
			return
		}
		write(hostInfo, health)
		time.Sleep(interval)
	}
}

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

func (ss *streamSession) noteHeartbeat(hb *agentv1.Heartbeat) {
	ss.trimHeartbeat(hb)
	var health *agentv1.Heartbeat
	if _, ok := wafHealthFromHeartbeat(hb); ok {
		health = hb
	}
	ss.s.heartbeats.note(ss.agentKey, ss.beatEvery, hb.HostInfoJson, health, ss.writeUnlessRevoked)
}

func (ss *streamSession) writeUnlessRevoked(hostInfo []byte, health *agentv1.Heartbeat) {
	if !ss.live.isRevoked() && !ss.live.hostRevokedNow() {
		ss.writeHeartbeat(hostInfo, health)
	}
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
		agentID := h.ebpfAgentID
		if agentID == "" {
			agentID = ss.s.resolveAgentID(h.projectID, h.agentName)
		}
		ss.s.storeAgentHostInfo(h.projectID, agentID, h.agentKind, hostInfo)
		// Here and not on receive: a report that flips in every heartbeat resends once per interval.
		ss.s.noteFirewallFeatures(h, hostInfo)
	}
	// WAF agents report inspection-health counters (panics, partial
	// coverage, parse budget) for the WAF Agents page.
	if h.ebpfAgentID != "" || health == nil {
		return
	}
	ss.s.storeWAFHealth(h.projectID, h.agentName, health)
	ss.catchUp(health.BundleGeneration)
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

// maxResends is how often one generation is sent again, so that an agent that refuses it is not sent
// it for ever.
const maxResends = 3

// catchUp sends the bundles of the project again when the agent reports an older generation than the
// stored one twice in a row: the bundle was lost, or the change was saved by another control plane on
// this database, which has no stream of the agent.
func (ss *streamSession) catchUp(applied *int64) {
	h := ss.h
	if applied == nil || h.agentKind != "waf" || ss.s.Repo == nil {
		return
	}
	agentID := h.agentID
	if agentID == "" {
		agentID = ss.s.resolveAgentID(h.projectID, h.agentName)
	}
	if agentID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stored, err := ss.s.Repo.WAF.GetBundleGeneration(ctx, agentID)
	if err != nil || *applied >= stored {
		ss.behind = 0
		return
	}
	if ss.behind++; ss.behind < 2 {
		return
	}
	ss.behind = 0
	if ss.resent != stored {
		ss.resent, ss.resends = stored, 0
	}
	if ss.resends++; ss.resends > maxResends {
		if ss.resends == maxResends+1 {
			log.Printf("[agentserver] agent=%s stays at bundle generation %d, %d was sent %d times again: not sent again until the next change or connect",
				h.agentName, *applied, stored, maxResends)
		}
		return
	}
	log.Printf("[agentserver] agent=%s reports bundle generation %d, sending %d again", h.agentName, *applied, stored)
	go ss.s.PushBundleToProject(h.projectID)
}
