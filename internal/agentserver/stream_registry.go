package agentserver

import (
	"fmt"
	"maps"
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

// registerStream makes h the push target for its credential. A newer
// connection with the same credential (tableflip reload, replicas sharing a
// certificate) replaces an older one.
func (s *Server) registerStream(h *streamHandle) {
	s.mu.Lock()
	s.streams[h.credentialID] = h
	s.mu.Unlock()
}

// unregisterStream removes h and its cached component status, but only while
// h still owns the credential's slot: an older connection closing after a
// newer one registered must not unhook the newer one.
//
// Lock order agentCompMu -> mu, as in GetAgentComponentStatusPerAgent.
func (s *Server) unregisterStream(h *streamHandle) {
	// An ack can no longer come from this stream, so its installs need not wait out their timeout.
	s.dropCertInstallsOf(h)
	s.agentCompMu.Lock()
	defer s.agentCompMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[h.credentialID] != h {
		return
	}
	delete(s.streams, h.credentialID)
	delete(s.agentCompStatus, h.credentialID)
}

// setAgentComponentStatus caches a component-status report from h. A report
// from a connection that no longer owns the credential is dropped so it
// cannot overwrite the current connection's report. It says whether the
// cached report changed.
func (s *Server) setAgentComponentStatus(h *streamHandle, status map[string]AgentComponentInfo) bool {
	s.agentCompMu.Lock()
	defer s.agentCompMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.streams[h.credentialID] != h {
		return false
	}
	// A v1 agent still lists the "crs" component (the rule set it downloaded);
	// no component of that name is shown.
	delete(status, "crs")
	old, held := s.agentCompStatus[h.credentialID]
	s.agentCompStatus[h.credentialID] = status
	return !held || !maps.Equal(old, status)
}

// GetAgentComponentStatus returns a merged map of component info across all
// connected agents.  For each component, the entry from the most-recently
// connected agent that has it installed wins.
func (s *Server) GetAgentComponentStatus() map[string]AgentComponentInfo {
	s.agentCompMu.RLock()
	defer s.agentCompMu.RUnlock()
	merged := make(map[string]AgentComponentInfo)
	for _, status := range s.agentCompStatus {
		for comp, info := range status {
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
// for all currently connected agents.
func (s *Server) GetAgentComponentStatusPerAgent() []AgentComponentReport {
	s.agentCompMu.RLock()
	defer s.agentCompMu.RUnlock()
	s.mu.RLock()
	defer s.mu.RUnlock()

	reports := make([]AgentComponentReport, 0, len(s.agentCompStatus))
	for credID, comps := range s.agentCompStatus {
		h, ok := s.streams[credID]
		if !ok || h.agentID == "" {
			continue
		}
		reports = append(reports, AgentComponentReport{AgentID: h.agentID, ProjectID: h.projectID, AgentName: h.agentName, CredentialID: credID, AgentKind: h.agentKind, Components: comps})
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
