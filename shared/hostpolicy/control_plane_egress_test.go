package hostpolicy

import (
	"encoding/json"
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
