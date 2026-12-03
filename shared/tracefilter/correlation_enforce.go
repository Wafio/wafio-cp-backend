package tracefilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
)

// Correlation enforcement: a host agent reporting
// CorrelationEnforcementFeature in Hello.features handles a BundleUpdate with
// command CorrelationEnforcementCommandID, whose JSON carries the project's
// enabled chains with action kill. The agent runs them on its own event
// stream and stops a chain on the host. Agents without the feature never get
// the message (an unknown BundleUpdate is applied as a host bundle and
// refused).
const (
	CorrelationEnforcementFeature   = "correlation_enforcement"
	CorrelationEnforcementCommandID = "trace:correlation"
	// CorrelationEnforcementMaxRules bounds the kill chains of a project and
	// of one message.
	CorrelationEnforcementMaxRules = 64
	// CorrelationEnforcementMaxRuleBytes bounds one kill chain as encoded, so
	// a full message stays under CorrelationEnforcementMaxBytes.
	CorrelationEnforcementMaxRuleBytes = 16 << 10
	// CorrelationEnforcementMaxBytes bounds one message.
	CorrelationEnforcementMaxBytes = 1 << 20
)

type correlationEnforcementMessage struct {
	Rules []json.RawMessage `json:"rules"`
}

// ValidateKillChain checks what a kill chain needs beyond
// ValidateCorrelationRule: its encoded size.
func ValidateKillChain(r *CorrelationRule) error {
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("the chain cannot be encoded: %v", err)
	}
	if len(b) > CorrelationEnforcementMaxRuleBytes {
		return fmt.Errorf("a chain set to kill must be at most %d KiB as sent to the agents (this one is %d bytes): shorten its lists", CorrelationEnforcementMaxRuleBytes>>10, len(b))
	}
	return nil
}

// BuildCorrelationEnforcement is the message for a project's enabled rules:
// the first CorrelationEnforcementMaxRules of them whose action is kill and
// that pass ValidateKillChain (the control plane refuses the others when
// they are saved). An empty list tells the agent to stop enforcing.
func BuildCorrelationEnforcement(rules []*CorrelationRule) []byte {
	m := correlationEnforcementMessage{Rules: []json.RawMessage{}}
	for _, r := range rules {
		if r == nil || !r.Kills() || len(m.Rules) == CorrelationEnforcementMaxRules {
			continue
		}
		b, err := json.Marshal(r)
		if err != nil || len(b) > CorrelationEnforcementMaxRuleBytes {
			log.Printf("[correlation] kill chain %q not sent to agents: too large or not encodable", r.Label())
			continue
		}
		m.Rules = append(m.Rules, b)
	}
	b, _ := json.Marshal(m) // raw messages that encoded once
	return b
}

var errCorrelationEnforcementInvalid = errors.New("invalid correlation enforcement message")

// ParseCorrelationEnforcement reads a CorrelationEnforcementCommandID
// message. A rule that does not decode, is not a kill chain or fails
// ValidateCorrelationRule (a newer control plane may name more than this
// agent knows) is left out and counted in dropped; the others stand. An
// error means the message itself is unusable.
func ParseCorrelationEnforcement(msg []byte) (rules []*CorrelationRule, dropped int, err error) {
	if len(msg) == 0 || len(msg) > CorrelationEnforcementMaxBytes {
		return nil, 0, errCorrelationEnforcementInvalid
	}
	var m correlationEnforcementMessage
	if err := json.Unmarshal(msg, &m); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errCorrelationEnforcementInvalid, err)
	}
	if m.Rules == nil {
		return nil, 0, errCorrelationEnforcementInvalid
	}
	for _, raw := range m.Rules {
		var r CorrelationRule
		if len(rules) == CorrelationEnforcementMaxRules || json.Unmarshal(raw, &r) != nil || !r.Kills() || ValidateCorrelationRule(&r) != nil {
			dropped++
			continue
		}
		rules = append(rules, &r)
	}
	return rules, dropped, nil
}
