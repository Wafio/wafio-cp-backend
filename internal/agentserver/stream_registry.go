package agentserver

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// AgentComponentInfo holds the installation status and metadata for a single
// security-data component as reported by a connected WAF agent.
type AgentComponentInfo struct {
	Exists     bool   `json:"exists"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"` // RFC3339 or empty
	Path       string `json:"path"`        // absolute path on the agent host
}

// BroadcastFetchSecurityData sends a FetchSecurityData command to all connected agents.
// Returns the number of agents that received the command.
func (s *Server) BroadcastFetchSecurityData(components []string, force bool) int {
	if s == nil {
		return 0
	}

	msg := &agentv1.ServerMessage{
		Kind: &agentv1.ServerMessage_FetchSecurityData{
			FetchSecurityData: &agentv1.FetchSecurityData{
				CommandId:               fmt.Sprintf("fsd-%d", time.Now().UnixNano()),
				Components:              strings.Join(components, ","),
				Force:                   force,
				MalwareFromControlPlane: true,
			},
		},
	}

	handles := s.streamsWhere(func(*streamHandle) bool { return true })
	return s.fanOut(handles, "fetch-security-data", func(h *streamHandle) error { return h.send(msg) })
}

// pushKey names the agent a stream speaks for among those of its credential: by what it calls
// itself and the address it comes from, and by kind, so that the WAF agent and the host agent of
// one machine do not replace each other. An enrolled credential was issued for one agent, so its
// newest stream replaces the one before from whatever address it comes.
func (h *streamHandle) pushKey() string {
	if h.bound {
		return h.credentialID
	}
	return h.agentKey() + "\x00" + h.peerIP
}

// agentKey is pushKey without the address: two streams that share it can be one agent before and
// after its address changed.
func (h *streamHandle) agentKey() string {
	return strings.Join([]string{h.credentialID, strconv.FormatBool(isHostAgentKind(h.agentKind)), h.hostname, h.agentName}, "\x00")
}

// registerStream makes h the push target for its agent. A newer connection of the same agent
// (tableflip reload) replaces the older one; other agents on the same credential keep theirs.
func (s *Server) registerStream(h *streamHandle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := h.pushKey()
	if older := s.streams[key]; older != nil {
		h.older, older.newer = older, h
		h.components = older.components // shown until h reports its own
	}
	s.streams[key] = h
}

// pushTarget says whether what is pushed to h's agent still goes to h.
func (s *Server) pushTarget(h *streamHandle) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.streams[h.pushKey()] == h && h.stillOpen()
}

// unregisterStream takes h out of its agent's streams. An older connection that closes after a
// newer one registered does not unhook the newer one, and when the newest closes first the one
// before it is the push target again.
func (s *Server) unregisterStream(h *streamHandle) {
	// An ack can no longer come from this stream, so its installs need not wait out their timeout.
	s.dropCertInstallsOf(h)
	if h.ebpfAgentID != "" {
		defer s.wakeTracePush(h.ebpfAgentID) // runs after the unlock: the push finds h gone
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.older != nil {
		h.older.newer = h.newer
	}
	switch key := h.pushKey(); {
	case h.newer != nil:
		h.newer.older = h.older
	case s.streams[key] != h: // not registered
	case h.older != nil:
		s.streams[key] = h.older
		go s.resumeStream(h.older)
	default:
		delete(s.streams, key)
	}
	h.older, h.newer = nil, nil
}

// resumeStream sends a stream that is the push target again the current state: what changed while
// its successor was registered went to that one only.
func (s *Server) resumeStream(h *streamHandle) {
	defer recoverPanic("resume-stream")
	if !h.stillOpen() {
		return
	}
	s.announceTelemetryDemand(h)
	s.sendCorrelationEnforcement(h)
	switch {
	case h.agentKind == "waf" && s.BundleLoader != nil:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		s.sendInitialBundle(ctx, h, time.Now().Unix())
	case isHostAgentKind(h.agentKind) && h.ebpfAgentID != "" && s.Repo != nil:
		go s.restoreTracePolicies(h)
		s.restoreEBPFState(h.ebpfAgentID, h.projectID)
	}
}

// setAgentComponentStatus keeps a component-status report with the stream that sent it; the views
// read the newest stream of each agent. It says whether the stream's report changed.
func (s *Server) setAgentComponentStatus(h *streamHandle, status map[string]AgentComponentInfo) bool {
	// A v1 agent still lists the "crs" component (the rule set it downloaded);
	// no component of that name is shown.
	delete(status, "crs")
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := h.components == nil || !maps.Equal(h.components, status)
	h.components = status
	return changed
}

// GetAgentComponentStatus returns a merged map of component info across all
// connected agents.  For each component, the entry from the most-recently
// connected agent that has it installed wins.
func (s *Server) GetAgentComponentStatus() map[string]AgentComponentInfo {
	handles := s.oldestFirst(func(*streamHandle) bool { return true })
	s.mu.RLock()
	defer s.mu.RUnlock()
	merged := make(map[string]AgentComponentInfo)
	for _, h := range handles {
		for comp, info := range h.components {
			if info.Exists {
				merged[comp] = info
			}
		}
	}
	return merged
}

// AgentComponentReport holds per-agent component status for multi-agent display.
type AgentComponentReport struct {
	AgentID      string                        `json:"agent_id"`
	ProjectID    string                        `json:"project_id"`
	AgentName    string                        `json:"agent_name"`
	CredentialID string                        `json:"credential_id"`
	AgentKind    string                        `json:"agent_kind"` // "waf" | "ebpf"
	Components   map[string]AgentComponentInfo `json:"components"`
}

// GetAgentComponentStatusPerAgent returns per-agent component status reports
// for all currently connected agents, the newest connection first: where replicas
// share an agent row, the first report of that row is the one shown.
func (s *Server) GetAgentComponentStatusPerAgent() []AgentComponentReport {
	handles := s.oldestFirst(func(h *streamHandle) bool { return h.agentID != "" })
	slices.Reverse(handles)
	s.mu.RLock()
	defer s.mu.RUnlock()

	reports := make([]AgentComponentReport, 0, len(handles))
	for _, h := range handles {
		if h.components != nil {
			reports = append(reports, AgentComponentReport{AgentID: h.agentID, ProjectID: h.projectID, AgentName: h.agentName, CredentialID: h.credentialID, AgentKind: h.agentKind, Components: h.components})
		}
	}

	return reports
}

// ConnectionStats returns a snapshot of currently-connected agents for
// dashboard display.
type ConnectionStats struct {
	CredentialID string    `json:"credential_id"`
	ProjectID    string    `json:"project_id"`
	AgentName    string    `json:"agent_name"`
	Hostname     string    `json:"hostname"`
	ConnectedAt  time.Time `json:"connected_at"`
}

func (s *Server) Connections(projectID string) []ConnectionStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []ConnectionStats
	for _, h := range s.streams {
		if projectID != "" && h.projectID != projectID {
			continue
		}
		out = append(out, ConnectionStats{
			CredentialID: h.credentialID,
			ProjectID:    h.projectID,
			AgentName:    h.agentName,
			Hostname:     h.hostname,
			ConnectedAt:  h.connectedAt,
		})
	}
	return out
}
