package handlers

import (
	"errors"
	"testing"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

// The addition that crosses the capacity is refused; a list already stored above it is not.
func TestPortPolicyCapacityRefusesOnlyGrowth(t *testing.T) {
	rules := func(n int) []hostpolicy.PortPolicyAPI {
		out := make([]hostpolicy.PortPolicyAPI, n)
		for i := range out {
			out[i] = hostpolicy.PortPolicyAPI{Port: uint16(i + 1), Proto: "tcp", Direction: "ingress", Action: "allow"}
		}
		return out
	}
	one := func(port uint16, action string) []hostpolicy.PortPolicyAPI {
		return []hostpolicy.PortPolicyAPI{{Port: port, Proto: "tcp", Direction: "ingress", Action: action}}
	}
	for _, tc := range []struct {
		name    string
		stored  int
		port    uint16
		refused bool
	}{
		{"up to the capacity", hostpolicy.PortPolicyCapacity - 1, 60000, false},
		{"past the capacity", hostpolicy.PortPolicyCapacity, 60000, true},
		{"replace at the capacity", hostpolicy.PortPolicyCapacity, 1, false},
		{"replace in a stored list above it", hostpolicy.PortPolicyCapacity + 10, 1, false},
		{"grow a stored list above it", hostpolicy.PortPolicyCapacity + 10, 60000, true},
	} {
		s := &ebpfDesiredState{PortPolicies: rules(tc.stored)}
		if err := addPortPolicies(s, one(tc.port, "drop")); errors.Is(err, hostpolicy.ErrPortPolicyCapacity) != tc.refused {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
