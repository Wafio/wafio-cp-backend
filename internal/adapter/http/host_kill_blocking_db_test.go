package httpadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
)

// Kill blocking: who may switch it, when "on" is refused, what is stored, sent and written to the
// audit log, and what the status says.
func TestDBKillBlocking(t *testing.T) {
	f := newRevokeFixture(t)
	ctx := context.Background()
	agentID := f.registerAgent(t, "owner", "kill-blocking", "host")
	q := "?agent_id=" + agentID
	base := "/api/projects/" + f.project + "/host/trace/"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	report := func(status string) {
		exec(`UPDATE agents SET last_status_json = $2::jsonb, last_seen = now() WHERE id = $1`, agentID, status)
	}
	put := func(as string, on any) testResponse {
		t.Helper()
		return call(t, f.app, http.MethodPut, base+"kill-blocking"+q, f.tokens[as], map[string]any{"kill_blocking": on})
	}
	stored := func(want string) {
		t.Helper()
		on, err := f.repo.EBPF.KillBlocking(ctx, agentID)
		if err != nil {
			t.Fatal(err)
		}
		got := "null"
		if on != nil {
			got = fmt.Sprint(*on)
		}
		if got != want {
			t.Fatalf("stored %s, want %s", got, want)
		}
	}
	status := func(choice any, reason string) {
		t.Helper()
		r := call(t, f.app, http.MethodGet, base+"status"+q, f.tokens["viewer"], nil)
		wantStatus(t, "status", r, fiber.StatusOK, "")
		on, has := r.body["kill_blocking"]
		if !has || on != choice || r.body["kill_blocking_unavailable"] != reason {
			t.Fatalf("status, want %v %q: %s", choice, reason, r.raw)
		}
	}
	refused := func(reason, message string) {
		t.Helper()
		r := put("owner", true)
		wantStatus(t, reason, r, fiber.StatusConflict, "KILL_BLOCKING_UNAVAILABLE")
		if r.body["reason"] != reason || r.body["error"] != message {
			t.Fatalf("%s: %s", reason, r.raw)
		}
		wantStatus(t, "off, "+reason, put("memberA", false), fiber.StatusOK, "")
		stored("false")
	}

	status(nil, "not_connected")
	wantStatus(t, "viewer off", put("viewer", false), fiber.StatusForbidden, "") // the route's refusal has no code
	wantStatus(t, "viewer on", put("viewer", true), fiber.StatusForbidden, "")
	wantStatus(t, "member on", put("memberA", true), fiber.StatusForbidden, "FORBIDDEN")
	foreign := call(t, f.app, http.MethodPut, "/api/projects/"+f.other+"/host/trace/kill-blocking"+q, f.tokens["memberB"], map[string]any{"kill_blocking": false})
	wantStatus(t, "through another project", foreign, fiber.StatusNotFound, "AGENT_NOT_FOUND")
	wantStatus(t, "not a member", put("outsider", false), fiber.StatusNotFound, "")
	for _, bad := range []any{"yes", nil, 1} {
		wantStatus(t, fmt.Sprintf("value %v", bad), put("owner", bad), fiber.StatusBadRequest, "BAD_REQUEST")
	}
	stored("null")

	refused("not_connected", "Not connected. The agent has not reported yet.")
	status(false, "not_connected")
	wantStatus(t, "off again", put("memberA", false), fiber.StatusOK, "")
	report(`{"trace":{"running":true,"lsm_state":"active"}}`)
	refused("not_connected", "Not connected. Last known state: off, seen less than a minute ago.")
	exec(`UPDATE agents SET kill_blocking = NULL WHERE id = $1`, agentID)
	if r := put("owner", true); r.body["error"] != "Not connected. Last known state: on, seen less than a minute ago." {
		t.Fatalf("seen blocking while nobody chose: %s", r.raw)
	}
	exec(`UPDATE agents SET kill_blocking = false WHERE id = $1`, agentID)

	// "Off" does not wait for a firewall policy the SSH check refuses to be saved.
	exec(`UPDATE agents SET host_info = '{"ssh_ports":[22]}', desired_state = '{"port_policy_config":{"enabled":true,
		"default_ingress":"deny","default_egress":"allow"},"port_policies":[]}' WHERE id = $1`, agentID)
	trace := call(t, f.app, http.MethodPut, base+"config"+q, f.tokens["owner"], map[string]any{"enabled": true, "min_severity": "info"})
	wantStatus(t, "a save of the desired state", trace, fiber.StatusBadRequest, "SSH_ALLOW_REQUIRED")
	wantStatus(t, "off beside it", put("owner", false), fiber.StatusOK, "")

	cred := f.provision(t, "memberA", f.project)
	if _, err := f.open(t, cred, "kill-blocking"); err != nil {
		t.Fatal(err)
	}
	refused("agent_too_old", "This host's agent is too old to be switched from here.")
	status(false, "agent_too_old")
	stream, err := f.open(t, cred, "kill-blocking", "kill_blocking")
	if err != nil {
		t.Fatal(err)
	}
	bundles := make(chan string, 64)
	go func() {
		for {
			msg, err := stream.Recv()
			if err != nil {
				return
			}
			if b := string(msg.GetBundle().GetBundleJson()); strings.Contains(b, `"trace_policies"`) {
				select {
				case bundles <- b:
				default:
				}
			}
		}
	}()
	sent := func(start string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for {
			select {
			case b := <-bundles:
				if strings.HasPrefix(b, start) {
					return
				}
			case <-deadline:
				t.Fatalf("no bundle that starts with %s", start)
			}
		}
	}

	for _, tc := range []struct{ report, reason, message string }{
		{`{"ebpf":{"running":true}}`, "tracing_stopped", "Not available while runtime tracing is stopped."},
		{`{"trace":{"running":false,"lsm_state":"off"}}`, "tracing_stopped", "Not available while runtime tracing is stopped."},
		{`{"trace":{"running":true,"lsm_state":"kernel_unsupported","lsm_host_off":true}}`, "kernel_unsupported",
			"Not available: this server's kernel has no BPF-LSM."},
		{`{"trace":{"running":true,"lsm_state":"kernel_lacks_bpf","lsm_host_off":true}}`, "kernel_lacks_bpf",
			"Not available yet: this server did not start with BPF-LSM."},
		{`{"trace":{"running":true,"lsm_state":"off","lsm_host_off":true}}`, "host_off",
			"Turned off on the server: it cannot be turned on from here."},
	} {
		report(tc.report)
		status(false, tc.reason)
		refused(tc.reason, tc.message)
	}

	report(`{"trace":{"running":true,"lsm_state":"off"}}`)
	status(false, "")
	on := put("owner", true)
	wantStatus(t, "on", on, fiber.StatusOK, "")
	if on.body["kill_blocking"] != true {
		t.Fatalf("on: %s", on.raw)
	}
	sent(`{"kill_blocking":true,`)
	status(true, "")
	wantStatus(t, "on again", put("owner", true), fiber.StatusOK, "")
	for len(bundles) > 0 {
		<-bundles
	}
	wantStatus(t, "off", put("memberA", false), fiber.StatusOK, "")
	sent(`{"kill_blocking":false,`)

	rows, err := f.repo.DB.Query(ctx, `SELECT metadata::text, actor_user_id::text FROM agent_audit
		WHERE project_id = $1 AND action = 'trace.kill_blocking_updated' AND target_type = 'agent' AND target_id = $2
		ORDER BY created_at`, f.project, agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var log []string
	for rows.Next() {
		var metadata, actor string
		if err := rows.Scan(&metadata, &actor); err != nil {
			t.Fatal(err)
		}
		var change map[string]*bool
		if err := json.Unmarshal([]byte(metadata), &change); err != nil {
			t.Fatal(err)
		}
		line, _ := json.Marshal(change)
		for name, id := range f.userIDs {
			if id == actor {
				log = append(log, name+" "+string(line))
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	const want = `memberA {"new":false,"old":null}; owner {"new":true,"old":false}; memberA {"new":false,"old":true}`
	if got := strings.Join(log, "; "); got != want {
		t.Errorf("audit log: %s\nwant: %s", got, want)
	}
}
