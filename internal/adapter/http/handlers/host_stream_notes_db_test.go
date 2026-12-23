package handlers

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// The status frame of the stream carries the notes of GET /host/status and GET /host/trace/status.
func TestDBStreamStatusCarriesTheCoverageNotes(t *testing.T) {
	h, project, _, agentID := olderAgentFixture(t)
	ctx := context.Background()
	policy := fullPolicy()
	if _, _, err := h.Repo.EBPF.CreateTracePolicy(ctx, policyToRow(agentID, &policy)); err != nil {
		t.Fatal(err)
	}
	out, ok := (&HostStreamHandler{Repo: h.Repo, Policy: h}).buildStatus(agentID)
	raw, err := json.Marshal(out)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	var frame struct {
		EBPF struct {
			Warnings []string `json:"coverage_warnings"`
		} `json:"ebpf"`
		Trace struct {
			Warnings  []string `json:"coverage_warnings"`
			Supported *bool    `json:"enforcement_coverage_supported"`
		} `json:"trace"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil {
		t.Fatal(err)
	}
	if strings.Join(frame.EBPF.Warnings, "|") != "from the agent|"+otherProtocolsUnsupported.Message {
		t.Errorf("firewall notes for %s: %s", project, raw)
	}
	if strings.Join(frame.Trace.Warnings, "|") != enforcementCoverageUnsupported.Message ||
		frame.Trace.Supported == nil || *frame.Trace.Supported {
		t.Errorf("trace notes: %s", raw)
	}
}
