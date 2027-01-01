package main

import (
	"strings"
	"testing"
)

func TestFetchDataRefusesUnknownProfile(t *testing.T) {
	old := fetchDataProfile
	t.Cleanup(func() { fetchDataProfile = old })
	fetchDataProfile = "controlplane"

	err := runFetchData(nil, nil)
	if err == nil {
		t.Fatal("an unknown --profile was accepted")
	}
	for _, want := range []string{`"controlplane"`, "all", "control-plane", "agent", "host-agent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}
