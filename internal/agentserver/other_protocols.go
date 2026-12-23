package agentserver

import (
	"context"
	"encoding/json"
	"log"
	"slices"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// The other_protocols settings and port rules with port 0 go only to host agents that list
// the feature in host_info.firewall_features: an older agent refuses the whole desired state on
// such a rule.

// withoutOtherProtocols returns the desired state without those parts, and whether it held any.
// A state without them comes back as it is, byte for byte.
func withoutOtherProtocols(state json.RawMessage) (json.RawMessage, bool, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(state, &doc); err != nil {
		return nil, false, err
	}
	held := false
	if raw, ok := doc["port_policy_config"]; ok {
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, false, err
		}
		n := len(cfg)
		delete(cfg, "other_protocols_ingress")
		delete(cfg, "other_protocols_egress")
		if len(cfg) != n {
			held = true
			encoded, err := json.Marshal(cfg)
			if err != nil {
				return nil, false, err
			}
			doc["port_policy_config"] = encoded
		}
	}
	if raw, ok := doc["port_policies"]; ok {
		var rules []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rules); err != nil {
			return nil, false, err
		}
		n := len(rules)
		rules = slices.DeleteFunc(rules, func(r map[string]json.RawMessage) bool { return string(r["port"]) == "0" })
		if len(rules) != n {
			held = true
			encoded, err := json.Marshal(rules)
			if err != nil {
				return nil, false, err
			}
			doc["port_policies"] = encoded
		}
	}
	if !held {
		return state, false, nil
	}
	out, err := json.Marshal(doc)
	return out, true, err
}

// ebpfStateSender picks the message for one host stream: msg, or the same state without the
// other_protocols parts for an agent that has not said it applies them.
func (s *Server) ebpfStateSender(agentID, projectID string, msg *agentv1.ServerMessage,
	state json.RawMessage) func(*streamHandle) *agentv1.ServerMessage {
	full := func(*streamHandle) *agentv1.ServerMessage { return msg }
	reduced, held, err := withoutOtherProtocols(state)
	if err != nil {
		log.Printf("[agentserver] desired state not reduced agent=%s: %v", agentID, err)
		return full
	}
	if !held {
		return full
	}
	bundleJSON, err := json.Marshal(map[string]json.RawMessage{"ebpf_state": reduced})
	if err != nil {
		return full
	}
	b := msg.GetBundle()
	old := &agentv1.ServerMessage{Kind: &agentv1.ServerMessage_Bundle{Bundle: &agentv1.BundleUpdate{
		CommandId: b.GetCommandId(), Generation: b.GetGeneration(), BundleJson: bundleJSON,
	}}}
	// What the agent last stored answers for a stream that has not reported yet.
	stored := false
	if s.Repo != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		features, err := s.Repo.EBPF.GetAgentFirewallFeatures(ctx, projectID, agentID)
		if err != nil {
			log.Printf("[agentserver] firewall features unavailable agent=%s: %v", agentID, err)
		}
		stored = slices.Contains(features, hostpolicy.PortPolicyFeatureOtherProtocols)
	}
	return func(h *streamHandle) *agentv1.ServerMessage {
		applies := stored
		if reported := h.otherProtocols.Load(); reported != nil {
			applies = *reported
		}
		if applies {
			return msg
		}
		return old
	}
}

// noteFirewallFeatures keeps whether the stream's agent says it applies the other_protocols
// parts. On a first report or a change the state that holds them is sent again, so an upgraded
// agent gets what was left out and a downgraded one drops what it refused.
func (s *Server) noteFirewallFeatures(h *streamHandle, hostInfo []byte) {
	var info struct {
		FirewallFeatures []string `json:"firewall_features"`
	}
	if !isHostAgentKind(h.agentKind) || len(hostInfo) == 0 || json.Unmarshal(hostInfo, &info) != nil {
		return
	}
	applies := slices.Contains(info.FirewallFeatures, hostpolicy.PortPolicyFeatureOtherProtocols)
	if previous := h.otherProtocols.Swap(&applies); previous != nil && *previous == applies {
		return
	}
	if s == nil || s.Repo == nil || h.ebpfAgentID == "" {
		return
	}
	go func() {
		defer recoverPanic("resend-ebpf-state")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		state, err := s.Repo.EBPF.GetDesiredState(ctx, h.ebpfAgentID)
		if err != nil {
			log.Printf("[agentserver] desired-state read failed agent=%s: %v", h.ebpfAgentID, err)
			return
		}
		if _, held, err := withoutOtherProtocols(state); err == nil && held {
			s.SendEBPFStateViaGRPC(h.ebpfAgentID, h.projectID, state)
		}
	}()
}
