package agentserver

import (
	"encoding/json"
	"strings"
	"testing"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

const otherProtocolsState = `{"_revision":"3",
	"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow","other_protocols_ingress":"essential"},
	"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"},{"port":0,"proto":"gre","direction":"ingress","action":"allow"}]}`

// sentStates pushes state to one host stream per name and returns the bundle each got. report
// is the host info a stream has sent, "" for none yet.
func sentStates(t *testing.T, state string, report map[string]string) map[string]string {
	t.Helper()
	got := make(map[string]chan string, len(report))
	s := &Server{streams: map[string]*streamHandle{}}
	for name, info := range report {
		ch := make(chan string, 1)
		got[name] = ch
		h := &streamHandle{agentKind: "host", projectID: "p", ebpfAgentID: "a",
			send: func(m *agentv1.ServerMessage) error { ch <- string(m.GetBundle().GetBundleJson()); return nil }}
		s.noteFirewallFeatures(h, []byte(info))
		s.streams[name] = h
	}
	s.SendEBPFStateViaGRPC("a", "p", json.RawMessage(state))
	out := make(map[string]string, len(report))
	for name, ch := range got {
		select {
		case out[name] = <-ch:
		default:
			t.Fatalf("%s got nothing", name)
		}
	}
	return out
}

func TestOtherProtocolsGoOnlyToAgentsThatApplyThem(t *testing.T) {
	sent := sentStates(t, otherProtocolsState, map[string]string{
		"new":        `{"firewall_features":["geo_allow","other_protocols"]}`,
		"old":        `{"firewall_features":["geo_allow"]}`,
		"unreported": "",
	})
	if !strings.Contains(sent["new"], `"other_protocols_ingress":"essential"`) || !strings.Contains(sent["new"], `"proto":"gre"`) {
		t.Errorf("new agent: %s", sent["new"])
	}
	for _, name := range []string{"old", "unreported"} {
		if strings.Contains(sent[name], "other_protocols") || strings.Contains(sent[name], `"port":0`) ||
			!strings.Contains(sent[name], `"port":22`) || !strings.Contains(sent[name], `"default_ingress":"deny"`) {
			t.Errorf("%s agent: %s", name, sent[name])
		}
	}
}

// A policy stored before the choice reaches every agent as the same bytes.
func TestStoredPolicyBundleIsUnchangedByTheFeature(t *testing.T) {
	stored := `{"_revision":"3","port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"},` +
		`"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"}]}`
	sent := sentStates(t, stored, map[string]string{
		"new": `{"firewall_features":["other_protocols"]}`,
		"old": `{}`,
	})
	if sent["new"] != sent["old"] || strings.Contains(sent["new"], "other_protocols") {
		t.Errorf("bundles differ:\n%s\n%s", sent["new"], sent["old"])
	}
	out, held, err := withoutOtherProtocols(json.RawMessage(stored))
	if err != nil || held || string(out) != stored {
		t.Errorf("reduced a stored state: held=%t %v %s", held, err, out)
	}
}
