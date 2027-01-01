package handlers

import "testing"

// The page of an app shows the challenge block of its project only while the agent uses it for the app.
func TestAgentTakesTheChallengeOfTheProjectOnlyWhenItIsOn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block any
		want  bool
	}{
		{"on", map[string]any{"enabled": true, "ip_rep_enabled": true}, true},
		{"off", map[string]any{"enabled": false, "ip_rep_enabled": true}, false},
		{"without the switch", map[string]any{"ip_rep_enabled": true}, false},
		{"none", nil, false},
	} {
		if got := agentTakesChallenge(tc.block); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
