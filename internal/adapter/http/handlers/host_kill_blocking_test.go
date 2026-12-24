package handlers

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// The status frame of the live stream carries the Kill blocking fields of GET /host/trace/status.
func TestDBStreamStatusCarriesKillBlocking(t *testing.T) {
	h, project, _, agentID := olderAgentFixture(t)
	frame := func(want string) {
		t.Helper()
		out, ok := (&HostStreamHandler{Repo: h.Repo, Policy: h}).buildStatus(agentID)
		raw, err := json.Marshal(out)
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		var got struct {
			Trace map[string]json.RawMessage `json:"trace"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		fields := string(got.Trace["kill_blocking"]) + " " + string(got.Trace["kill_blocking_unavailable"])
		if fields != want {
			t.Errorf("kill blocking fields %q, want %q: %s", fields, want, raw)
		}
	}
	frame(`null "agent_too_old"`)
	if _, err := h.Repo.EBPF.SetKillBlocking(context.Background(), project, agentID, true); err != nil {
		t.Fatal(err)
	}
	frame(`true "agent_too_old"`)
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                "less than a minute ago",
		time.Minute:      "1 minute ago",
		59 * time.Minute: "59 minutes ago",
		time.Hour:        "1 hour ago",
		47 * time.Hour:   "47 hours ago",
		48 * time.Hour:   "2 days ago",
	} {
		if got := ago(time.Now().Add(-d)); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
