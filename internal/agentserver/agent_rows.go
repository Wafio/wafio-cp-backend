package agentserver

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// ForgetAgent drops every cached (project, name) → agentID entry pointing at
// agentID, so decisions from a still-connected stream of a deleted agent stop
// resolving to it. Called by the agent delete handler and by the
// decision writer when the database reports the agent gone.
func (s *Server) ForgetAgent(agentID string) {
	if s == nil || agentID == "" {
		return
	}
	s.agentIDMu.Lock()
	for k, v := range s.agentIDCache {
		if v == agentID {
			delete(s.agentIDCache, k)
		}
	}
	s.agentIDMu.Unlock()
}

// touchAgentLastSeen updates agents.last_seen for the (project_id,
// agent_name) pair. Called on connect and on heartbeats so the dashboard
// ONLINE indicator stays accurate when only the gRPC stream is active (no
// HTTP bundle pull).
func (s *Server) touchAgentLastSeen(projectID, agentName string) {
	if s == nil || s.Repo == nil || s.Repo.EBPF == nil {
		return
	}
	if projectID == "" || agentName == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.Repo.EBPF.TouchAgentLastSeenByName(ctx, projectID, agentName); err != nil {
		log.Printf("[agentserver] touch last_seen failed project=%s name=%q: %v", projectID, agentName, err)
	}
}

// touchStreamLiveness marks a connected agent as seen: agents.last_seen by
// id for host agents (by project and name for WAF agents). Synchronous.
func (s *Server) touchStreamLiveness(projectID, ebpfAgentID, agentName string) {
	defer recoverPanic("touch-last-seen")
	if s == nil || s.Repo == nil {
		return
	}
	if ebpfAgentID == "" {
		s.touchAgentLastSeen(projectID, agentName)
	} else if s.Repo.EBPF != nil {
		tCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Repo.EBPF.TouchAgentLastSeen(tCtx, projectID, ebpfAgentID)
	}
}

// noteHostTouch marks the host a stream is bound to as seen, unless revoked says no by then. The
// agents of a host share one write: each writing for itself, they queued on the host's row.
func (s *Server) noteHostTouch(projectID, hostID string, every time.Duration, revoked func() bool) {
	if hostID == "" || s.Repo == nil || s.Repo.Host == nil {
		return
	}
	s.heartbeats.note("host\x00"+hostID, every, nil, nil, func([]byte, *agentv1.Heartbeat) {
		if revoked() {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.Repo.Host.TouchHeartbeat(ctx, projectID, hostID)
	})
}

// storeAgentHostInfo decodes a JSON HostInfo blob sent in a Heartbeat and
// persists it via UpdateAgentHostInfo. Synchronous; the heartbeat goroutine
// of the stream calls it.
func (s *Server) storeAgentHostInfo(projectID, agentName, kind string, hostInfoJSON []byte) {
	defer recoverPanic("store-host-info")
	if s == nil || s.Repo == nil || s.Repo.EBPF == nil || len(hostInfoJSON) == 0 {
		return
	}
	agentID := s.resolveAgentID(projectID, agentName)
	if agentID == "" {
		return
	}
	if kind == "" {
		kind = "waf"
	}
	var hi struct {
		Hostname     string `json:"hostname"`
		OS           string `json:"os"`
		OSVersion    string `json:"os_version"`
		KernelRel    string `json:"kernel_release"`
		Arch         string `json:"arch"`
		CPUCount     int    `json:"cpu_count"`
		MemoryTotal  uint64 `json:"memory_total_bytes"`
		VirtType     string `json:"virt_type"`
		AgentVersion string `json:"agent_version"`
		BootTime     int64  `json:"boot_time"`
	}
	if err := json.Unmarshal(hostInfoJSON, &hi); err != nil {
		log.Printf("[agentserver] decode host_info_json: %v", err)
		return
	}
	row := repository.AgentHostInfoRow{
		Raw:         hostInfoJSON,
		Hostname:    hi.Hostname,
		OS:          hi.OS,
		OSVersion:   hi.OSVersion,
		Kernel:      hi.KernelRel,
		Arch:        hi.Arch,
		CPUCount:    hi.CPUCount,
		MemoryTotal: int64(min(hi.MemoryTotal, math.MaxInt64)), //nolint:gosec // clamped to MaxInt64 by min
		VirtType:    hi.VirtType,
		Version:     hi.AgentVersion,
		Kind:        kind,
		BootUnix:    hi.BootTime,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Repo.EBPF.UpdateAgentHostInfo(ctx, projectID, agentID, row); err != nil {
		log.Printf("[agentserver] update host_info agent=%s: %v", agentID, err)
	}
	// Auto-link unattached agent to host if hostname matches a registered host in the project
	if hi.Hostname != "" && s.Repo.EBPF.GetAgentHostID(ctx, agentID) == "" {
		if host, err := s.Repo.Host.GetByName(ctx, projectID, hi.Hostname); err == nil && host != nil {
			_ = s.Repo.EBPF.LinkAgentToHost(ctx, projectID, agentID, host.ID)
		} else if siblingHostID := s.Repo.EBPF.GetHostIDByHostname(ctx, projectID, hi.Hostname); siblingHostID != "" {
			_ = s.Repo.EBPF.LinkAgentToHost(ctx, projectID, agentID, siblingHostID)
		}
	}
}

// uuidPattern matches the canonical 8-4-4-4-12 UUID layout. Used to detect
// the "static" sentinel and other non-UUID app_id values reported by agents.
func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}

// How long a name without an agent row is remembered, and how many such names: every decision of its
// stream asked the database again.
const (
	agentIDMissTTL = time.Second
	agentIDMissMax = 4096
)

// resolveAgentID returns the agent_id row for (project_id, agent_name) with
// a per-process cache. Returns "" if the agent isn't registered yet.
func (s *Server) resolveAgentID(projectID, agentName string) string {
	if projectID == "" || agentName == "" || s.Repo == nil || s.Repo.EBPF == nil {
		return ""
	}
	key := projectID + "|" + agentName
	s.agentIDMu.RLock()
	id, ok := s.agentIDCache[key]
	missed := s.agentIDMissed[key]
	s.agentIDMu.RUnlock()
	if ok && id != "" {
		return id
	}
	if time.Now().Before(missed) {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resolved, err := s.Repo.EBPF.LookupAgentIDByName(ctx, projectID, agentName)
	if errors.Is(err, pgx.ErrNoRows) {
		s.agentIDMu.Lock()
		if s.agentIDMissed == nil || len(s.agentIDMissed) >= agentIDMissMax {
			s.agentIDMissed = map[string]time.Time{}
		}
		s.agentIDMissed[key] = time.Now().Add(agentIDMissTTL)
		s.agentIDMu.Unlock()
	}
	if err != nil || resolved == "" {
		return ""
	}
	s.agentIDMu.Lock()
	s.agentIDCache[key] = resolved
	s.agentIDMu.Unlock()
	return resolved
}

// storeAgentFeatures records whether the agent can run script rules, whether it supports
// maintenance mode and whether it serves TLS certificates, as reported in its Hello. hostBound
// says that the stream's credential is bound to a host: only such a stream writes the TLS flag of
// an agent row that has a host (UpdateAgentFeatures).
// Synchronous; Stream calls it before it registers the stream, so a CertificateStatus that the
// agent sends after its first bundle finds the flag written. A failure is logged, since without the
// flag no key is sent and nothing else says why.
func (s *Server) storeAgentFeatures(projectID, agentID string, features []string, hostBound bool) {
	defer recoverPanic("store-agent-features")
	if agentID == "" {
		log.Printf("[agentserver] agent features not stored, the agent has no row yet project=%s", projectID)
		return
	}
	w := s.healthWriter()
	if w == nil {
		log.Printf("[agentserver] agent features not stored, no store project=%s agent=%s", projectID, agentID)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := w.UpdateAgentFeatures(ctx, projectID, agentID, engine.AgentScriptRules(features), engine.AgentMaintenanceMode(features),
		engine.AgentTLSCertificates(features), engine.AgentRuleEachValue(features), hostBound); err != nil {
		log.Printf("[agentserver] store agent features failed project=%s agent=%s: %v", projectID, agentID, err)
	}
}
