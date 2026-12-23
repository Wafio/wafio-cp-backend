package agentserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// PushTracePoliciesViaGRPC pushes all persisted trace policies for the given
// agent to the connected host agent stream as a BundleUpdate whose bundle_json
// contains {"trace_policies": [...]}. This is the gRPC replacement for the
// old HTTP-callback resync mechanism (which broke after callback_url removal).
//
// Pushes are serialised per agent and coalesced (a request arriving while a
// push for the agent is in progress causes one more push, which reads the
// rows afresh), and at most tracePushPerProject pushes of one project load
// and send at once (push_trace.go): a multi-host apply never queues its
// pushes in front of another tenant's.
func (s *Server) PushTracePoliciesViaGRPC(agentID, projectID string) {
	// Callers run this on its own goroutine; a panic must not kill the process.
	defer recoverPanic("push-trace-policies")
	if s == nil || agentID == "" {
		return
	}
	s.scheduleTracePush(agentID, projectID)
}

// pushTracePoliciesOnce loads the agent's trace policies and sends them.
func (s *Server) pushTracePoliciesOnce(agentID, projectID string) {
	defer recoverPanic("push-trace-policies")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := s.Repo.EBPF.ListTracePoliciesByAgent(ctx, agentID)
	if err != nil {
		return
	}

	// Build a minimal slice of policy maps for the agent to consume.
	type policyEntry struct {
		ID                 int      `json:"id"`
		Name               string   `json:"name"`
		Description        string   `json:"description"`
		Enabled            bool     `json:"enabled"`
		EventTypes         []string `json:"event_types"`
		MinSeverity        string   `json:"min_severity"`
		MatchComm          string   `json:"match_comm"`
		MatchCommMode      string   `json:"match_comm_mode,omitempty"` // absent = legacy substring on the agent
		MatchFilename      string   `json:"match_filename"`
		MatchUID           *uint32  `json:"match_uid,omitempty"`
		MatchDestPort      string   `json:"match_dest_port"`
		MatchDestIP        string   `json:"match_dest_ip,omitempty"`
		Action             string   `json:"action"`
		KillAcknowledged   bool     `json:"kill_acknowledged,omitempty"`
		KernelEnforce      bool     `json:"kernel_enforce"`
		MITRETechniqueID   string   `json:"mitre_technique_id,omitempty"`
		MITRETechniqueName string   `json:"mitre_technique_name,omitempty"`
		MITRETactic        string   `json:"mitre_tactic,omitempty"`
		Severity           string   `json:"severity,omitempty"`
		Tags               []string `json:"tags,omitempty"`
	}
	policies := make([]policyEntry, 0, len(rows))
	for _, r := range rows {
		if r.PolicyID == nil || *r.PolicyID <= 0 {
			log.Printf("[agentserver] refuse invalid trace policy snapshot for agent=%s", agentID)
			return
		}
		var uid *uint32
		if r.MatchUID != nil {
			v := uint32(*r.MatchUID)
			uid = &v
		}
		policies = append(policies, policyEntry{
			ID:                 *r.PolicyID,
			Name:               r.Name,
			Description:        r.Description,
			Enabled:            r.Enabled,
			EventTypes:         r.EventTypes,
			MinSeverity:        r.MinSeverity,
			MatchComm:          r.MatchComm,
			MatchCommMode:      r.MatchCommMode,
			MatchFilename:      r.MatchFilename,
			MatchUID:           uid,
			MatchDestPort:      r.MatchDestPort,
			MatchDestIP:        r.MatchDestIP,
			Action:             r.Action,
			KillAcknowledged:   r.KillAcknowledged,
			KernelEnforce:      r.KernelEnforce || r.KernelEnforceRequested,
			MITRETechniqueID:   r.MITRETechniqueID,
			MITRETechniqueName: r.MITRETechniqueName,
			MITRETactic:        r.MITRETactic,
			Severity:           r.Severity,
			Tags:               r.Tags,
		})
	}

	bundle := map[string]any{"trace_policies": policies}
	bundleJSON, jerr := json.Marshal(bundle)
	if jerr != nil {
		return
	}

	nextGeneration := s.nextTracePushGeneration()
	msg := &agentv1.ServerMessage{
		Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
			CommandId:  fmt.Sprintf("trace-policy-push-%d", time.Now().UnixNano()),
			Generation: nextGeneration,
			BundleJson: bundleJSON,
		}},
	}

	handles := s.streamsWhere(func(h *streamHandle) bool {
		return h.projectID == projectID && isHostAgentKind(h.agentKind) && h.ebpfAgentID == agentID
	})
	pushed := s.fanOut(handles, "push-trace-policies", func(h *streamHandle) error {
		if err := h.sendHostBundle("trace_policies", msg); err != nil {
			return err
		}
		log.Printf("[agentserver] pushed %d trace policies to agent=%s", len(policies), h.agentName)
		return nil
	})
	if pushed == 0 {
		log.Printf("[agentserver] no connected host agent found for agentID=%s to push policies", agentID)
	}
}

// PushBundleToProject loads the current bundle for projectID and pushes it
// to every connected WAF agent in that project. Called after any operation
// that changes the bundle (route creation/deletion, app update, etc.) so
// agents pick up changes immediately without waiting for a reconnect.
//
// Handles are copied under s.mu; loads and sends happen after it is
// released. The bundle is per agent name (each agent only gets its own
// routes), so it is loaded once per distinct name, not once per connection.
// Host/eBPF agents never receive a WAF bundle.
func (s *Server) PushBundleToProject(projectID string) {
	// Callers run this on its own goroutine; a panic must not kill the process.
	defer recoverPanic("push-bundle")
	if s == nil || s.BundleLoader == nil || projectID == "" {
		return
	}
	handles := s.streamsWhere(func(h *streamHandle) bool {
		return h.projectID == projectID && h.agentKind == "waf"
	})
	if len(handles) == 0 {
		return
	}
	// One message per agent name: the bundle does not depend on the agent, so two connections with the
	// same name (a tableflip upgrade overlapping its predecessor) get the same one.
	type loaded struct {
		msg *agentv1.ServerMessage
		ok  bool
	}
	msgs := make(map[string]loaded, len(handles))
	changed := make(map[string][]string, len(handles))
	for _, h := range handles {
		if _, done := msgs[h.agentName]; done {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		agentBundle, agentGen, loadErr := s.BundleLoader.LoadBundle(ctx, projectID, h.agentName)
		cancel()
		if loadErr != nil {
			log.Printf("[agentserver] push-bundle load failed agent=%s: %v", h.agentName, loadErr)
			msgs[h.agentName] = loaded{}
			continue
		}
		bundle, legacy := engine.NormalizeBundle(agentBundle)
		changed[h.agentName] = legacy
		msgs[h.agentName] = loaded{ok: true, msg: &agentv1.ServerMessage{
			Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
				CommandId:  fmt.Sprintf("push-%d", time.Now().UnixNano()),
				Generation: agentGen,
				BundleJson: bundle,
			}},
		}}
	}
	targets := handles[:0]
	for _, h := range handles {
		if msgs[h.agentName].ok {
			targets = append(targets, h)
		}
	}
	s.fanOut(targets, "push-bundle", func(h *streamHandle) error {
		msg := msgs[h.agentName].msg
		if err := h.sendHostBundle("waf_config", msg); err != nil {
			return err
		}
		h.noteChanges(changed[h.agentName])
		log.Printf("[agentserver] pushed bundle gen=%d to agent=%s", msg.GetBundle().GetGeneration(), h.agentName)
		return nil
	})
}

// isHostAgentKind reports whether kind is a host/eBPF agent.
func isHostAgentKind(kind string) bool { return kind == "host" || kind == "ebpf" }

// SendEBPFStateViaGRPC sends the full desired eBPF state (config, blocklist,
// allowlist, geo_blocked, port_policies, egress_blocklist) to the connected
// eBPF/host agent for agentID as a BundleUpdate message. The bundle_json
// payload has the form {"ebpf_state": {...}}. Fire-and-forget: the agent acks
// asynchronously via CommandAck.
func (s *Server) SendEBPFStateViaGRPC(agentID, projectID string, state json.RawMessage) {
	// Callers run this on its own goroutine; a panic must not kill the process.
	defer recoverPanic("push-ebpf-state")
	if s == nil || agentID == "" || len(state) == 0 {
		return
	}
	revision, revisionErr := repository.DesiredStateRevision(state)
	if revisionErr != nil {
		log.Printf("[agentserver] invalid desired-state revision agent=%s", agentID)
		return
	}
	if revision == 0 {
		if s.Repo == nil {
			return
		}
		initCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		stored, err := s.Repo.EBPF.CompareAndSwapDesiredState(initCtx, projectID, agentID, 0, state)
		if errors.Is(err, repository.ErrDesiredStateConflict) {
			stored, err = s.Repo.EBPF.GetDesiredState(initCtx, agentID)
		}
		cancel()
		if err != nil {
			log.Printf("[agentserver] desired-state revision initialization failed agent=%s: %v", agentID, err)
			return
		}
		state = stored
		revision, revisionErr = repository.DesiredStateRevision(state)
		if revisionErr != nil || revision <= 0 {
			return
		}
	}
	state, revisionErr = desiredStateForDelivery(state)
	if revisionErr != nil {
		return
	}
	bundle := make(map[string]json.RawMessage)
	bundle["ebpf_state"] = state
	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		return
	}
	msg := &agentv1.ServerMessage{
		Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
			CommandId:  fmt.Sprintf("ebpf-state-%d", time.Now().UnixNano()),
			Generation: revision,
			BundleJson: bundleJSON,
		}},
	}
	handles := s.streamsWhere(func(h *streamHandle) bool {
		return h.projectID == projectID && isHostAgentKind(h.agentKind) && h.ebpfAgentID == agentID
	})
	messageFor := s.ebpfStateSender(agentID, projectID, msg, state)
	s.fanOut(handles, "send-ebpf-state", func(h *streamHandle) error {
		if err := h.sendHostBundle("ebpf_state", messageFor(h)); err != nil {
			return err
		}
		log.Printf("[agentserver] sent ebpf state to agent=%s", h.agentName)
		return nil
	})
}
