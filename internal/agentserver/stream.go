package agentserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Stream is the bidirectional connection. The first message MUST be Hello.
func (s *Server) Stream(stream agentv1.AgentControl_StreamServer) error {
	ctx := stream.Context()
	projectID := projectIDFrom(ctx)
	credID := credentialIDFrom(ctx)
	if projectID == "" || credID == "" {
		return status.Error(codes.Unauthenticated, "missing project context")
	}

	// Track the stream before anything else so a revoke from now on ends it, then re-read the
	// credential: a revoke that landed between the
	// interceptor's lookup and the tracking would otherwise be missed.
	live, untrack := s.trackLive(credID, projectID)
	defer untrack()
	opened := time.Now()
	leave, ok := s.admit(credID, "credential="+credID, maxStreamsPerCredential, maxConnectsPerCredentialInMinute, opened)
	if !ok {
		return status.Error(codes.ResourceExhausted, "too many streams for this credential")
	}
	defer leave()
	accepted := false
	defer func() {
		if !accepted {
			s.uncount(credID, opened)
		}
	}()
	address := addressStreamKey(ctx, credID)
	leaveAddress, ok := s.admit(address, "credential="+credID+" address="+peerIP(ctx), maxStreamsPerCredential, maxConnectsPerCredentialInMinute, opened)
	if !ok {
		return status.Error(codes.ResourceExhausted, "too many refused streams from this address")
	}
	defer leaveAddress()
	fp, _ := ctx.Value(ctxKeyFingerprint).(string)
	if !s.credentialStillValid(ctx, fp, credID, projectID) {
		return errCredentialRevoked
	}
	rx := s.newStreamReceiver(stream, live, fp, credID, projectID)
	defer rx.close()

	hello, err := awaitHello(rx)
	if err != nil {
		return err
	}
	boundHello(hello)
	who := fmt.Sprintf("credential=%s name=%.100q host=%.100q", credID, hello.GetAgentName(), hello.GetHostname())
	leaveAgent, ok := s.admit(agentStreamKey(ctx, credID, hello), who, maxStreamsPerAgent, maxConnectsPerAgentMinute, time.Now())
	if !ok {
		return status.Error(codes.ResourceExhausted, "too many streams for this agent")
	}
	defer leaveAgent()
	id, err := s.admitHello(ctx, live, rx, hello, fp, projectID, credID)
	if err != nil {
		return err
	}
	accepted = true
	s.uncount(address, opened)

	// The agent's id as the dashboard and the API show it (agents.id), not the credential's. A WAF
	// agent's row is resolved from its name; a host agent's was resolved by the Hello validation.
	id.agentID = id.ebpfAgentID
	if id.agentID == "" {
		id.agentID = s.resolveAgentID(projectID, hello.GetAgentName())
	}

	// Send Welcome.
	now := time.Now().Unix()
	if err := stream.Send(&agentv1.ServerMessage{
		Kind: &agentv1.ServerMessage_Welcome{Welcome: &agentv1.Welcome{
			AgentId:          id.agentID,
			ServerTimeUnix:   now,
			HeartbeatSeconds: 30,
		}},
	}); err != nil {
		return err
	}

	handle := s.newStreamHandle(ctx, stream, live, rx, hello, id)
	// Register before loading the first bundle so a push that lands in between
	// reaches this connection rather than a predecessor of the same agent. sendHostBundle rejects an older generation, so the initial
	// bundle cannot overwrite a newer pushed one.
	rx.handle = handle
	s.registerStream(handle)
	defer s.unregisterStream(handle)
	// Deferred after unregisterStream, so that it runs before it: the worker is stopped and refuses
	// requests by the time unregisterStream drops the installs of the stream.
	defer handle.stopDeliveries()
	defer handle.dropPurges()
	s.announceTelemetryDemand(handle)
	s.sendCorrelationEnforcement(handle)

	// Send initial bundle for WAF agents only. Host/eBPF agents don't need routing
	// config; sending a WAF bundle to them would be wasteful/confusing.
	if id.agentKind == "waf" && s.BundleLoader != nil {
		s.sendInitialBundle(ctx, handle, now)
	}

	log.Printf("[agentserver] agent connected: project=%s kind=%s credential=%s name=%q host=%q",
		projectID, id.agentKind, credID, hello.GetAgentName(), hello.GetHostname())

	if isHostAgentKind(id.agentKind) && id.ebpfAgentID != "" {
		go s.restoreEBPFState(id.ebpfAgentID, projectID)
		go s.restoreTracePolicies(handle)
	}

	// Touch agents.last_seen (and hosts.last_seen when bound to a host) on
	// connect so the dashboard flips ONLINE immediately, on every heartbeat,
	// and while the stream waits for the receive budget.
	every := s.heartbeatInterval
	if every <= 0 {
		every = heartbeatMinInterval
	}
	revoked := func() bool { return live.isRevoked() || live.hostRevokedNow() }
	touchLive := func() {
		s.touchStreamLiveness(projectID, id.ebpfAgentID, hello.GetAgentName())
		s.noteHostTouch(projectID, handle.currentHostID(), every, revoked)
	}
	// Heartbeats and liveness are written once per interval for one agent, however many streams.
	agent := id.ebpfAgentID
	if agent == "" {
		agent = projectID + "\x00" + strings.TrimSpace(hello.GetAgentName())
	}
	// A key of its own, so that the touch on connect does not delay the first heartbeat.
	touch := func() {
		s.heartbeats.note("touch\x00"+agent, every, nil, nil, func([]byte, *agentv1.Heartbeat) {
			if !revoked() {
				touchLive()
			}
		})
	}
	touch()
	rx.onStall = touch

	sess := &streamSession{s: s, ctx: ctx, rx: rx, h: handle, live: live, touchLive: touchLive, agentKey: agent, beatEvery: every}
	return sess.receive()
}

// streamIdentity is who a stream turned out to be once its Hello was accepted.
type streamIdentity struct {
	agentKind string
	// ebpfAgentID and hostID are set for host agents (resolved during validateHello).
	ebpfAgentID, hostID string
	// agentID is the agents.id row the dashboard shows.
	agentID string
}

// awaitHello reads the first message, which must be Hello.
func awaitHello(rx *streamReceiver) (*agentv1.Hello, error) {
	first, err := rx.recv()
	if err != nil {
		return nil, err
	}
	hello := first.GetHello()
	if hello == nil {
		return nil, status.Error(codes.InvalidArgument, "first message must be Hello")
	}
	return hello, nil
}

// admitHello validates the Hello credentials before anything else. The mTLS handshake already
// proved this stream belongs to projectID, but the caller still has to prove its identity
// (agent_name for WAF agents; host_key for eBPF/host agents). A revoke that lands while it runs
// ends the stream here.
func (s *Server) admitHello(ctx context.Context, live *liveStream, rx *streamReceiver, hello *agentv1.Hello, fp, projectID, credID string) (streamIdentity, error) {
	validate := s.validateHello
	if s.helloValidator != nil {
		validate = s.helloValidator
	}
	agentKind, ebpfAgentID, hostID, vErr := validate(ctx, projectID, hello)
	if vErr != nil {
		log.Printf("[agentserver] hello rejected project=%s name=%q: %v",
			projectID, hello.GetAgentName(), vErr)
		return streamIdentity{}, vErr
	}
	// A revoke (or project delete) that landed while Hello was being
	// validated must not still get a Welcome and a bundle: look at the
	// disconnect signal and re-read the credential once more.
	if live.isRevoked() || !s.credentialStillValid(ctx, fp, credID, projectID) {
		log.Printf("[agentserver] credential revoked during hello, closing stream project=%s credential=%s", projectID, credID)
		return streamIdentity{}, errCredentialRevoked
	}
	// Likewise for the host: bind the stream to it first, so a
	// revoke from now on reaches it, then re-read the host once.
	s.bindLive(live, hostID, ebpfAgentID)
	rx.hostID = hostID
	if live.hostRevokedNow() || !s.hostStillActive(ctx, projectID, hostID) {
		log.Printf("[agentserver] host revoked during hello, closing stream project=%s host=%s", projectID, hostID)
		return streamIdentity{}, errHostRevoked
	}
	return streamIdentity{agentKind: agentKind, ebpfAgentID: ebpfAgentID, hostID: hostID}, nil
}

// newStreamHandle makes the handle through which the server pushes commands to the stream.
func (s *Server) newStreamHandle(ctx context.Context, stream agentv1.AgentControl_StreamServer, live *liveStream, rx *streamReceiver, hello *agentv1.Hello, id streamIdentity) *streamHandle {
	projectID := projectIDFrom(ctx)
	sendMu := &sync.Mutex{}
	send := func(m *agentv1.ServerMessage) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(m)
	}
	if id.ebpfAgentID == "" {
		// DisconnectHost also matches streams by the host's agent ids.
		s.bindLive(live, id.hostID, id.agentID)
	}
	rx.agentID = id.agentID
	binding, bound := bindingFrom(ctx)
	if id.ebpfAgentID == "" {
		s.storeAgentFeatures(projectID, id.agentID, hello.GetFeatures(), bound)
		s.storeEdgeFeatures(projectID, id.agentID, hello.GetFeatures())
	}
	h := &streamHandle{
		agentID:      id.agentID,
		projectID:    projectID,
		credentialID: credentialIDFrom(ctx),
		agentName:    hello.GetAgentName(),
		hostname:     hello.GetHostname(),
		agentVersion: hello.GetAgentVersion(),
		connectedAt:  time.Now(),
		send:         send,
		agentKind:    id.agentKind,
		ebpfAgentID:  id.ebpfAgentID,
		hostID:       id.hostID,
		disconnect:   live.markStuck,
		features:     hello.GetFeatures(),
		binding:      binding,
		bound:        bound,
		peerIP:       peerIP(ctx),
		open:         func() bool { return ctx.Err() == nil && !live.ending() },
	}
	if id.hostID == "" && id.agentID != "" {
		if linked, _, ok := s.agentHost(ctx, id.agentID); ok {
			h.linkedHost.Store(&linked)
		}
	}
	return h
}

// sendInitialBundle sends a WAF agent its routing bundle right after Welcome. welcomedAt is the
// server time of the Welcome, which names the command.
func (s *Server) sendInitialBundle(ctx context.Context, handle *streamHandle, welcomedAt int64) {
	bundleJSON, gen, berr := s.BundleLoader.LoadBundle(ctx, handle.projectID, handle.agentName)
	if !handle.stillOpen() {
		// Revoked between Welcome and here: send no bundle; streamSession.receive
		// returns Unauthenticated.
		bundleJSON = nil
	}
	if berr == nil && len(bundleJSON) > 0 {
		bundleJSON = handle.bundleForAgent(bundleJSON)
		s.noteBundleSize(handle.agentID, len(bundleJSON))
	}
	if berr == nil && len(bundleJSON) > 0 && handle.takes(bundleJSON) {
		initMsg := &agentv1.ServerMessage{
			Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
				CommandId:  fmt.Sprintf("init-%d", welcomedAt),
				Generation: gen,
				BundleJson: bundleJSON,
			}},
		}
		// Bounded like every push: a stuck initial Send marks the stream
		// stuck and streamSession.receive ends it.
		_ = s.sendBounded(handle, func() error { return handle.sendHostBundle("waf_config", initMsg) })
		// Removals that waited for this agent go out after its first bundle, on their own goroutine so
		// that the receive loop is not held up by the database.
		if handle.mayReceivePurges() {
			go s.sendPendingPurges(handle, "")
		}
	} else if berr != nil {
		log.Printf("[agentserver] bundle load for project=%s failed: %v", handle.projectID, berr)
		go s.PushBundleToProject(handle.projectID) // tries until it can be read
	}
}

// restoreEBPFState pushes the desired eBPF state to a host agent that reconnected, so it restores
// its configuration. Delivery is retried until the agent acks "applied": a fire-and-forget push
// here meant an agent that restarted under a deny-by-default port policy came back with an empty
// rule table; every allow-listed port stayed unreachable until the next config edit.
func (s *Server) restoreEBPFState(ebpfAgentID, projectID string) {
	defer recoverPanic("push-ebpf-state-retry")
	const maxAttempts = 10
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		state, err := s.Repo.EBPF.GetDesiredState(ctx, ebpfAgentID)
		cancel()
		// An empty desired state ("{}") is pushed too: delivery spells
		// it out as an explicit reset (desiredStateForDelivery), so an
		// agent drops a saved policy the control plane no longer has
		// (e.g. a host deleted and re-registered).
		if err != nil {
			log.Printf("[agentserver] desired-state read failed agent=%s attempt=%d: %v", ebpfAgentID, attempt, err)
		} else {
			s.SendEBPFStateViaGRPC(ebpfAgentID, projectID, state)
		}
		time.Sleep(3 * time.Second)
		if s.EBPFStateApplied(ebpfAgentID, projectID) {
			log.Printf("[agentserver] ebpf state applied agent=%s attempt=%d", ebpfAgentID, attempt)
			return
		}
	}
	log.Printf("[agentserver] ebpf state push unconfirmed after %d attempts agent=%s", maxAttempts, ebpfAgentID)
}

const defaultTraceRestoreDelay, traceRestoreMaxDelay = 3 * time.Second, time.Minute

// restoreTracePolicies sends a host agent that connected its trace policy set, the empty
// one too: an agent that only lost its stream holds the set of before, and policies may have
// been changed or deleted since. Nothing else sends it to an agent that stays connected, so it
// is tried, ever less often, for as long as this stream takes the pushes.
func (s *Server) restoreTracePolicies(h *streamHandle) {
	defer recoverPanic("restore-trace-policies")
	wait := s.traceRestoreDelay
	if wait <= 0 {
		wait = defaultTraceRestoreDelay
	}
	// A takeover finds the state of the stream's earlier turn: only a later apply counts. It also
	// finds that turn's loop still waiting, which ends at its next look.
	since, turn := s.nextTracePushGeneration(), h.restoreTurn.Add(1)
	for attempt := 1; ; attempt++ {
		s.scheduleTracePush(h.ebpfAgentID, h.projectID)
		time.Sleep(wait)
		if h.restoreTurn.Load() != turn || !s.pushTarget(h) || h.untraced.Load() || h.tracePoliciesAppliedAfter(since) {
			return
		}
		if attempt == 5 {
			log.Printf("[agentserver] trace policies not confirmed by agent=%s, still trying", h.agentName)
		}
		wait = min(2*wait, traceRestoreMaxDelay)
	}
}

// streamSession is the receive side of one connected agent.
type streamSession struct {
	s         *Server
	ctx       context.Context
	rx        *streamReceiver
	h         *streamHandle
	touchLive func()
	live      *liveStream
	agentKey  string        // one per agent, whatever its streams
	beatEvery time.Duration // shortest time between two writes of agentKey

	lastBundleSource string // used by the agent's heartbeat writer only
	// How often in a row the agent reported an older bundle than the stored one, and how often the
	// generation resent was sent again. Used by the heartbeat writer only.
	behind, resends  int
	resent           int64
	badPayloadLogged bool
	hostInfoIgnored  bool // logged once per stream
	statusIgnored    bool // likewise
}

// receive handles the messages of the agent. It stops on EOF, context cancellation or revocation.
func (ss *streamSession) receive() error {
	h := ss.h
	for {
		msg, err := ss.rx.recv()
		if err != nil {
			return ss.recvError(err)
		}
		if hb := msg.GetHeartbeat(); hb != nil {
			ss.noteHeartbeat(hb)
			continue
		}
		if dec := msg.GetDecision(); dec != nil {
			ss.onDecision(dec)
			continue
		}
		if ack := msg.GetAck(); ack != nil {
			if err := ss.onAck(ack); err != nil {
				return err
			}
			continue
		}
		if cs := msg.GetCertificateStatus(); cs != nil {
			ss.s.handleCertificateStatus(h, cs)
			continue
		}
		if es := msg.GetEdgeStatus(); es != nil {
			ss.s.handleEdgeStatus(h, es)
			continue
		}
		// Unknown messages are tolerated for forward-compat.
	}
}

// recvError maps the error of a receive to the result of the stream: nil for a plain close.
func (ss *streamSession) recvError(err error) error {
	h := ss.h
	if errors.Is(err, errCredentialRevoked) {
		log.Printf("[agentserver] stream closed, credential revoked: project=%s credential=%s name=%q",
			h.projectID, h.credentialID, h.agentName)
		return err
	}
	if errors.Is(err, errStreamStuck) {
		log.Printf("[agentserver] stream closed, push send deadline exceeded: project=%s credential=%s name=%q",
			h.projectID, h.credentialID, h.agentName)
		return err
	}
	if errors.Is(err, context.Canceled) || ss.ctx.Err() != nil {
		return nil
	}
	log.Printf("[agentserver] recv error project=%s: %v", h.projectID, err)
	return err
}

func (ss *streamSession) onDecision(dec *agentv1.WAFDecisionEvent) {
	h := ss.h
	if h.agentKind != "waf" {
		return // a host agent decides on no request
	}
	ss.s.enrichDecision(h.projectID, dec)
	rawURI := redactDecisionAtIngest(dec)
	ss.s.persistDecision(h.projectID, h.agentName, dec)
	ss.s.Broker.Publish(h.projectID, dec)
	if dec.GetAction() == "block" {
		ss.s.enqueueBlockRaw(h.projectID, h.agentName, dec, rawURI)
	}
}

func (ss *streamSession) onAck(ack *agentv1.CommandAck) error {
	h := ss.h
	if ack.GetCommandId() == hostPolicySourceCommandID {
		h.recordPolicySource(ack.GetError())
		return nil
	}
	h.recordHostBundleAck(ack)
	ss.s.recordUnblockAck(h, ack)
	ss.s.recordCertificateInstallAck(h, ack)
	ss.s.recordCachePurgeAck(h, ack)
	// eBPF telemetry batches are sent as CommandAck with a special
	// command_id so we can reuse the existing proto message without
	// a schema change.
	if (ack.GetCommandId() == "ebpf:telemetry" || ack.GetCommandId() == "ebpf:telemetry:v2") && isHostAgentKind(h.agentKind) && ss.s.EBPFIngest != nil {
		if err := ss.ingestTelemetryAck(ack); err != nil {
			return err
		}
	}
	// Agents send a component-status report on connect so the
	// dashboard can display their installed security-data files.
	if ack.GetCommandId() == "secdata:status" {
		payload := ack.GetError() // Error field carries the JSON payload (same pattern as eBPF telemetry)
		if payload != "" {
			ss.noteComponentStatus(payload)
		}
	}
	return nil
}

// Bounds of a component-status report, which is held while the agent is connected: agents list
// about ten components.
const (
	maxComponentStatusBytes = 64 << 10
	maxStatusComponents     = 64
)

func (ss *streamSession) noteComponentStatus(payload string) {
	var components map[string]AgentComponentInfo
	if len(payload) <= maxComponentStatusBytes && json.Unmarshal([]byte(payload), &components) != nil {
		return
	}
	if len(payload) > maxComponentStatusBytes || len(components) > maxStatusComponents {
		if !ss.statusIgnored {
			ss.statusIgnored = true
			log.Printf("[agentserver] component status of %d bytes ignored agent=%q", len(payload), ss.h.agentName)
		}
		return
	}
	if ss.s.setAgentComponentStatus(ss.h, components) {
		log.Printf("[agentserver] agent %q reported the status of %d components", ss.h.agentName, len(components))
	}
}

// ingestTelemetryAck stores the telemetry batch an ack carries. An error ends the stream: the
// agent was revoked, stuck or gone while the batch waited for its receive budget.
func (ss *streamSession) ingestTelemetryAck(ack *agentv1.CommandAck) error {
	h := ss.h
	v2 := ack.GetCommandId() == "ebpf:telemetry:v2"
	payload := []byte(ack.GetError()) // Error field carries the JSON payload
	if gz := ack.GetPayload(); len(gz) > 0 && v2 {
		// gzip JSON is charged at its inflated size before inflating, and is accepted only on a
		// stream whose Hello claimed telemetry_demand (the agent's claim, not an acknowledged
		// announcement). Any other stream drops it uninflated and uncharged.
		var ierr error
		if !h.supportsTelemetryDemand() {
			payload, ierr = nil, errBadTelemetryPayload
		} else {
			payload, ierr = ss.rx.inflateTelemetry(gz)
		}
		if ierr != nil {
			if !errors.Is(ierr, errBadTelemetryPayload) {
				return ierr // revoked, stuck or ended while waiting
			}
			if !ss.badPayloadLogged {
				ss.badPayloadLogged = true
				log.Printf("[agentserver] dropped a malformed compressed telemetry batch project=%s agent=%s (logged once per stream)", h.projectID, h.ebpfAgentID)
			}
			return nil
		}
	}
	if len(payload) > 0 {
		ingestCtx, ingestCancel := context.WithTimeout(context.Background(), 5*time.Second)
		ss.s.ingestHostTelemetry(ingestCtx, h, h.projectID, h.ebpfAgentID, h.hostID, payload, v2)
		ingestCancel()
	}
	return nil
}
