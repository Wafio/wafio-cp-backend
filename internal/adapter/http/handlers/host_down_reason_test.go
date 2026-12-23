package handlers

import (
	"encoding/json"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/agentserver"
)

func TestExplainUnavailableFirewall(t *testing.T) {
	for _, tc := range []struct{ name, status, err, want string }{
		{"reason added", `{"down_reason":"attach XDP: busy"}`, "firewall unavailable", "firewall unavailable: attach XDP: busy"},
		{"agent without a reason", `{"running":false}`, "firewall unavailable", "firewall unavailable"},
		{"another failure", `{"down_reason":"x"}`, "runtime tracing unavailable", "runtime tracing unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var status map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.status), &status); err != nil {
				t.Fatal(err)
			}
			states := map[string]agentserver.HostBundleApplyStatus{"ebpf_state": {Status: "failed", Error: tc.err}}
			explainUnavailableFirewall(states, status)
			if got := states["ebpf_state"]; got.Error != tc.want || got.Status != "failed" || len(states) != 1 {
				t.Fatalf("%+v", states)
			}
		})
	}
	states := map[string]agentserver.HostBundleApplyStatus{}
	explainUnavailableFirewall(states, map[string]json.RawMessage{"down_reason": json.RawMessage(`"x"`)})
	if len(states) != 0 {
		t.Fatalf("a delivery was made up: %+v", states)
	}
}
