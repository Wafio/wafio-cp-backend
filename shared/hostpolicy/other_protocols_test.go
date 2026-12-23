package hostpolicy

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestOtherProtocolPortRules(t *testing.T) {
	for _, tc := range []struct {
		rule PortPolicyAPI
		ok   bool
	}{
		{PortPolicyAPI{Proto: "gre", Action: "allow"}, true},
		{PortPolicyAPI{Proto: "47", Action: "allow", Direction: "both"}, true},
		{PortPolicyAPI{Proto: "253", Action: "allow"}, true},
		{PortPolicyAPI{Proto: "icmp", Action: "drop"}, false},
		{PortPolicyAPI{Proto: "icmp", Action: "log"}, false},
		{PortPolicyAPI{Proto: "tcp", Action: "allow"}, false},
		{PortPolicyAPI{Proto: "17", Action: "allow"}, false},
		{PortPolicyAPI{Proto: "0", Action: "allow"}, false},
		{PortPolicyAPI{Proto: "256", Action: "allow"}, false},
		{PortPolicyAPI{Proto: "any", Action: "allow"}, false},
		{PortPolicyAPI{Action: "allow"}, false},
		{PortPolicyAPI{Port: 22, Proto: "gre", Action: "allow"}, false},
		{PortPolicyAPI{Port: 22, Proto: "47", Action: "allow"}, false},
	} {
		err := ValidatePortPolicyRule(tc.rule)
		if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrInvalidPortPolicy) {
			t.Errorf("%+v: err = %v", tc.rule, err)
		}
	}
	if got := CanonicalPortPolicy(PortPolicyAPI{Proto: "47", Action: "allow"}).Proto; got != "gre" {
		t.Errorf("canonical 47 = %q", got)
	}
	// A number and its name are one map slot; two protocols are two.
	gre := PortPolicyAPI{Proto: "gre"}
	if !SamePortPolicyKey(gre, PortPolicyAPI{Proto: "47"}) || SamePortPolicyKey(gre, PortPolicyAPI{Proto: "esp"}) ||
		SamePortPolicyKey(gre, PortPolicyAPI{}) {
		t.Error("protocol rules key wrongly")
	}
}

func TestOtherProtocolWarnings(t *testing.T) {
	codes := func(cfg PortPolicyConfigAPI, rules ...PortPolicyAPI) []string {
		t.Helper()
		in := FirewallSafetyInput{
			Config:           &FullConfigAPI{Global: GlobalConfigAPI{EnableConntrack: true}},
			PortPolicyConfig: &cfg,
			PortPolicies:     append(rules, PortPolicyAPI{Port: 22, Proto: "tcp", Action: "allow"}),
			SSHPorts:         []uint16{22},
		}
		warnings, err := ValidateFirewallSafety(in)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, w := range warnings {
			if w.Code == WarnOtherProtocolsTunnel || w.Code == WarnOtherProtocolsPing {
				out = append(out, w.Code)
			}
		}
		return out
	}
	deny := func(mode string) PortPolicyConfigAPI {
		return PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow", OtherProtocolsIngress: mode}
	}
	allow := func(proto string) PortPolicyAPI { return PortPolicyAPI{Proto: proto, Action: "allow"} }
	for _, tc := range []struct {
		name string
		got  []string
		want []string
	}{
		{"absent", codes(deny("")), nil},
		{"allow", codes(deny("allow")), nil},
		{"essential", codes(deny("essential")), []string{WarnOtherProtocolsTunnel}},
		{"essential with a tunnel rule", codes(deny("essential"), allow("esp")), nil},
		{"deny", codes(deny("deny")), []string{WarnOtherProtocolsTunnel, WarnOtherProtocolsPing}},
		{"deny with rules", codes(deny("deny"), allow("gre"), allow("icmp"), allow("icmpv6")), nil},
		{"default allow", codes(PortPolicyConfigAPI{Enabled: true, DefaultIngress: "allow", OtherProtocolsIngress: "deny"}), nil},
		{"disabled", codes(PortPolicyConfigAPI{DefaultIngress: "deny", OtherProtocolsIngress: "deny"}), nil},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	// One ICMP rule covers one address family: the warning names the other.
	cfg := deny("deny")
	for have, want := range map[string]string{"icmp": "over IPv6", "icmpv6": "over IPv4"} {
		warnings, err := ValidateFirewallSafety(FirewallSafetyInput{
			Config:           &FullConfigAPI{Global: GlobalConfigAPI{EnableConntrack: true}},
			PortPolicyConfig: &cfg,
			PortPolicies:     []PortPolicyAPI{allow("gre"), allow(have), {Port: 22, Proto: "tcp", Action: "allow"}},
			SSHPorts:         []uint16{22},
		})
		if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0].Message, want) {
			t.Errorf("%s rule only: %v, %+v", have, err, warnings)
		}
	}
	_, err := ValidateFirewallSafety(FirewallSafetyInput{PortPolicyConfig: &PortPolicyConfigAPI{OtherProtocolsEgress: "drop"}})
	if code, _ := FirewallErrorCode(err); code != "OTHER_PROTOCOLS_INVALID" {
		t.Errorf("unknown mode: %v", err)
	}
}

// Policies stored before these fields existed keep their bytes: the agent bundle and its digest
// do not change on an upgrade.
func TestAbsentChoicesAreOmitted(t *testing.T) {
	cfg, err := json.Marshal(PortPolicyConfigAPI{Enabled: true, DefaultIngress: "deny", DefaultEgress: "allow"})
	if err != nil || string(cfg) != `{"enabled":true,"default_ingress":"deny","default_egress":"allow"}` {
		t.Errorf("config = %s, %v", cfg, err)
	}
	policy, err := json.Marshal(EnforcementPolicy{Action: "kill"})
	var keys map[string]json.RawMessage
	if err != nil || json.Unmarshal(policy, &keys) != nil {
		t.Fatal(err)
	}
	if _, ok := keys["enforcement_coverage"]; ok {
		t.Errorf("policy = %s", policy)
	}
}

func TestNeedsOtherProtocols(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   *PortPolicyConfigAPI
		rules []PortPolicyAPI
		want  bool
	}{
		{"nothing", nil, nil, false},
		{"allow", &PortPolicyConfigAPI{OtherProtocolsIngress: "allow"}, []PortPolicyAPI{{Port: 22}}, false},
		{"essential", &PortPolicyConfigAPI{OtherProtocolsEgress: "essential"}, nil, true},
		{"rule", nil, []PortPolicyAPI{{Proto: "esp"}}, true},
	} {
		if got := NeedsOtherProtocols(tc.cfg, tc.rules); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
