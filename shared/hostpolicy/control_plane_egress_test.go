package hostpolicy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestControlPlaneEgressValues(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{
		{"", true},
		{ControlPlaneEgressAnyProcess, true},
		{ControlPlaneEgressAgentsOnly, true},
		{"agents", false},
	} {
		_, err := ValidateHostFirewall(FirewallSafetyInput{
			Config:           &FullConfigAPI{},
			PortPolicyConfig: &PortPolicyConfigAPI{ControlPlaneEgress: tc.value},
		}, true)
		code, _ := FirewallErrorCode(err)
		if tc.ok && err != nil || !tc.ok && code != "CONTROL_PLANE_EGRESS_INVALID" {
			t.Errorf("%q: %v (%s)", tc.value, err, code)
		}
	}
}

// A policy stored before the field existed is written back without it.
func TestPortPolicyWithoutControlPlaneEgressKeepsItsBytes(t *testing.T) {
	const stored = `{"enabled":true,"default_ingress":"allow","default_egress":"deny"}`
	var cfg PortPolicyConfigAPI
	if err := json.Unmarshal([]byte(stored), &cfg); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(cfg)
	if err != nil || string(out) != stored {
		t.Fatalf("%s %v", out, err)
	}
}

// The warnings about the control-plane port under egress Deny All. The
// dashboard tests the same table.
func TestControlPlanePortWarnings(t *testing.T) {
	rule := func(action, proto, direction string) PortPolicyAPI {
		return PortPolicyAPI{Port: 9090, Proto: proto, Direction: direction, Action: action}
	}
	allow := rule("allow", "tcp", "egress")
	temporaryAllow, expiredAllow, temporaryDrop := allow, allow, rule("drop", "tcp", "egress")
	temporaryAllow.TTLMs, temporaryDrop.TTLMs = 60_000, 60_000
	expiredAllow.ExpiresAt = "2020-01-01T00:00:00Z"
	const missing, open = WarnEgressControlPlaneRuleMissing, WarnEgressControlPlaneRuleOpen
	for _, tc := range []struct {
		name     string
		choice   string
		oldAgent bool
		egress   string
		rules    []PortPolicyAPI
		want     string
	}{
		{"any process, no rule", "any_process", false, "deny", nil, missing},
		{"any process, rule", "any_process", false, "deny", []PortPolicyAPI{allow}, ""},
		{"no stored choice, no rule", "", false, "deny", nil, missing},
		{"agents only, no rule", "agents_only", false, "deny", nil, ""},
		{"agents only, rule", "agents_only", false, "deny", []PortPolicyAPI{allow}, open},
		{"any protocol, both directions", "agents_only", false, "deny", []PortPolicyAPI{rule("allow", "any", "both")}, open},
		{"log rule", "agents_only", false, "deny", []PortPolicyAPI{rule("log", "tcp", "egress")}, open},
		{"temporary rule", "agents_only", false, "deny", []PortPolicyAPI{temporaryAllow}, open},
		{"rule behind a temporary drop", "agents_only", false, "deny", []PortPolicyAPI{temporaryDrop, rule("allow", "any", "egress")}, open},
		{"rule behind a drop", "agents_only", false, "deny", []PortPolicyAPI{rule("drop", "tcp", "egress"), rule("allow", "any", "egress")}, ""},
		{"expired rule", "agents_only", false, "deny", []PortPolicyAPI{expiredAllow}, ""},
		{"udp rule", "agents_only", false, "deny", []PortPolicyAPI{rule("allow", "udp", "egress")}, ""},
		{"ingress rule", "agents_only", false, "deny", []PortPolicyAPI{rule("allow", "tcp", "ingress")}, ""},
		{"rule for another port", "agents_only", false, "deny", []PortPolicyAPI{{Port: 443, Proto: "tcp", Direction: "egress", Action: "allow"}}, ""},
		{"default allow", "agents_only", false, "allow", []PortPolicyAPI{allow}, ""},
		{"older agent, no rule", "agents_only", true, "deny", nil, missing},
		{"older agent, rule", "agents_only", true, "deny", []PortPolicyAPI{allow}, ""},
	} {
		warnings, err := ValidateFirewallSafety(FirewallSafetyInput{
			Config:                        &FullConfigAPI{Global: GlobalConfigAPI{EnableConntrack: true}},
			PortPolicyConfig:              &PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", DefaultEgress: tc.egress, ControlPlaneEgress: tc.choice},
			PortPolicies:                  tc.rules,
			ControlPlaneEgressUnsupported: tc.oldAgent,
		})
		got := ""
		for _, w := range warnings {
			if w.Code == missing || w.Code == open {
				got += w.Code
				if !strings.Contains(w.Message, "9090/tcp") {
					t.Errorf("%s: no port in %q", tc.name, w.Message)
				}
			}
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: got %q, want %q (%v)", tc.name, got, tc.want, err)
		}
	}
}
