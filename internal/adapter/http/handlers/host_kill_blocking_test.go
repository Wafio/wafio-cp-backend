package handlers

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/apicontract"
	"github.com/wafio/wafio-cp-backend/internal/application"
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

// The dashboard merges frames, so a part the agent stopped reporting is sent as not running, with
// its Kill blocking fields and when the agent was last seen.
func TestDBStreamStatusSendsAPartNoLongerReported(t *testing.T) {
	h, _, _, agentID := olderAgentFixture(t)
	for _, tc := range []struct{ stored, part, want string }{
		{`{"ebpf":{"running":true}}`, "trace",
			`running=false never_reported=false kill_blocking=null kill_blocking_unavailable="agent_too_old"`},
		{`{"trace":{"running":true}}`, "ebpf", `running=false never_reported=true kill_blocking= kill_blocking_unavailable=`},
	} {
		if _, err := h.Repo.DB.Exec(context.Background(), `UPDATE agents SET last_status_json = $2::jsonb WHERE id = $1`,
			agentID, tc.stored); err != nil {
			t.Fatal(err)
		}
		out, ok := (&HostStreamHandler{Repo: h.Repo, Policy: h}).buildStatus(agentID)
		raw, err := json.Marshal(out)
		if !ok || err != nil {
			t.Fatal(ok, err)
		}
		var got map[string]map[string]json.RawMessage
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		var line []string
		for _, key := range []string{"running", "never_reported", "kill_blocking", "kill_blocking_unavailable"} {
			line = append(line, key+"="+string(got[tc.part][key]))
		}
		if fields := strings.Join(line, " "); fields != tc.want {
			t.Errorf("%s of %s: %s, want %s", tc.part, tc.stored, fields, tc.want)
		}
		for _, part := range []string{"ebpf", "trace"} {
			if got[part]["agent_last_seen"] == nil || string(got[part]["agent_online"]) != "true" {
				t.Errorf("%s of %s lacks the liveness fields: %s", part, tc.stored, raw)
			}
		}
	}
}

type pushRecorder struct {
	olderAgentPusher
	pushed chan string
}

func (p pushRecorder) PushTracePoliciesViaGRPC(agentID, _ string) { p.pushed <- agentID }

// Saving the stored choice again sends it again: that is how an operator retries.
func TestDBKillBlockingSavedAgainIsPushedAgain(t *testing.T) {
	h, project, _, agentID := olderAgentFixture(t)
	pushes := pushRecorder{pushed: make(chan string, 4)}
	h.GRPCSrv = pushes
	// A project is read with its description, which the fixture leaves NULL.
	if _, err := h.Repo.DB.Exec(context.Background(), `UPDATE projects SET description = '' WHERE id = $1`, project); err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Put("/api/projects/:id/host/trace/kill-blocking", h.PutKillBlocking)
	for _, save := range []string{"first", "same value again"} {
		req := httptest.NewRequest("PUT", "/api/projects/"+project+"/host/trace/kill-blocking?agent_id="+agentID,
			strings.NewReader(`{"kill_blocking":false}`))
		resp, err := apicontract.FiberTest(t, app, req, -1)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != fiber.StatusOK {
			t.Fatalf("%s: %d", save, resp.StatusCode)
		}
		select {
		case got := <-pushes.pushed:
			if got != agentID {
				t.Fatalf("%s: pushed to %s", save, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: nothing pushed", save)
		}
	}
}

// switchableAgent is a connected agent that takes the Kill blocking switch.
type switchableAgent struct{ plainPusher }

func (switchableAgent) HostAgentFeature(string, string, string) (bool, bool) { return true, true }

// An agent restarted with neither part sends its host info alone. The GETs and the frame then say
// that both are stopped, not what was reported before, nor that the host never reported.
func TestDBStatusOfAHostThatRunsNeitherPartAnyMore(t *testing.T) {
	h, project, _, agentID := olderAgentFixture(t)
	h.GRPCSrv = switchableAgent{}
	ctx := context.Background()
	// A project is read with its description, which the fixture leaves NULL.
	if _, err := h.Repo.DB.Exec(ctx, `UPDATE projects SET description = '' WHERE id = $1`, project); err != nil {
		t.Fatal(err)
	}
	batch := &application.HostTelemetryPayload{HostInfo: &application.AgentHostInfo{Hostname: "web1"}}
	if err := NewHostTelemetryIngest(h.Repo).IngestDecoded(ctx, project, agentID, "", batch); err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Get("/api/projects/:id/host/status", h.GetStatus)
	app.Get("/api/projects/:id/host/trace/status", h.GetTraceStatus)
	get := func(path string) (status map[string]any) {
		t.Helper()
		resp, err := apicontract.FiberTest(t, app, httptest.NewRequest("GET", "/api/projects/"+project+path+"?agent_id="+agentID, nil), -1)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if err := json.NewDecoder(resp.Body).Decode(&status); err != nil || resp.StatusCode != fiber.StatusOK {
			t.Fatal(path, resp.StatusCode, err)
		}
		return status
	}
	out, ok := (&HostStreamHandler{Repo: h.Repo, Policy: h}).buildStatus(agentID)
	raw, err := json.Marshal(out)
	var frame map[string]map[string]any
	if !ok || err != nil || json.Unmarshal(raw, &frame) != nil {
		t.Fatal(ok, err, string(raw))
	}
	for name, firewall := range map[string]map[string]any{"GET": get("/host/status"), "frame": frame["ebpf"]} {
		if firewall["running"] != false || firewall["never_reported"] == true {
			t.Errorf("%s of the firewall: %v", name, firewall)
		}
	}
	for name, trace := range map[string]map[string]any{"GET": get("/host/trace/status"), "frame": frame["trace"]} {
		if trace["running"] != false || trace["kill_blocking_unavailable"] != "tracing_stopped" {
			t.Errorf("%s of the trace: %v", name, trace)
		}
	}
}
