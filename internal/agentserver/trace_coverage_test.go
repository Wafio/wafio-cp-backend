package agentserver

import (
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
)

// An agent gets the bytes it got before the column existed, unless a policy is full and the agent
// lists the feature.
func TestTracePolicyBundlesCoverage(t *testing.T) {
	id := 1
	row := repository.TracePolicyRow{PolicyID: &id, Name: "p", Enabled: true, EventTypes: []string{"execve"}, MinSeverity: "low",
		MatchComm: "nc", MatchCommMode: "word", Action: "kill", EnforcementCoverage: "standard"}
	// The bytes an agent got before the column existed.
	const before = `{"trace_policies":[{"id":1,"name":"p","description":"","enabled":true,"event_types":["execve"],` +
		`"min_severity":"low","match_comm":"nc","match_comm_mode":"word","match_filename":"","match_dest_port":"",` +
		`"action":"kill","kernel_enforce":false}]}`
	full, standard, err := tracePolicyBundles([]repository.TracePolicyRow{row})
	if err != nil || string(full) != before || standard != nil {
		t.Errorf("standard policy: %v\n%s\n%s", err, full, standard)
	}
	row.EnforcementCoverage = "full"
	full, standard, err = tracePolicyBundles([]repository.TracePolicyRow{row})
	if err != nil || !strings.Contains(string(full), `"enforcement_coverage":"full"`) || string(standard) != before {
		t.Errorf("full policy: %v\n%s\n%s", err, full, standard)
	}
}

func TestHostAgentFeature(t *testing.T) {
	s := &Server{streams: map[string]*streamHandle{
		"a": {agentKind: "host", projectID: "p", ebpfAgentID: "a", features: []string{"enforcement_coverage"}},
		"b": {agentKind: "host", projectID: "p", ebpfAgentID: "b"},
	}}
	for _, tc := range []struct {
		agent, project       string
		supported, connected bool
	}{
		{"a", "p", true, true},
		{"b", "p", false, true},
		{"a", "other", false, false},
		{"c", "p", false, false},
	} {
		supported, connected := s.HostAgentFeature(tc.agent, tc.project, "enforcement_coverage")
		if supported != tc.supported || connected != tc.connected {
			t.Errorf("%s/%s: %t %t", tc.project, tc.agent, supported, connected)
		}
	}
}
