package httpadapter

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// The other_protocols setting and protocol rules: validated, kept by an update that does not
// name them, and reported as left out for an agent that does not apply them.
func TestDBHostFirewallOtherProtocols(t *testing.T) {
	f := newDBFixture(t)
	tok := f.tokens["owner"]
	agentID := f.registerAgent(t, "owner", "fw-other", "host")
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	report := func(features string) {
		exec(`UPDATE agents SET host_info = $2::jsonb WHERE id = $1`, agentID, `{"ssh_ports":[22],"firewall_features":`+features+`}`)
	}
	report(`[]`)
	// A policy stored before the setting existed.
	exec(`UPDATE agents SET last_status_json = '{"ebpf":{"running":true,"coverage_warnings":["from the agent"]}}',
		desired_state = '{"config":{"global":{"enabled":true,"enable_conntrack":true}},
		"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"},
		"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"}]}' WHERE id = $1`, agentID)
	stored := func() string {
		t.Helper()
		var raw string
		if err := f.repo.DB.QueryRow(ctx, `SELECT desired_state::text FROM agents WHERE id = $1`, agentID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	base := "/api/projects/" + f.project + "/host/"
	q := "?agent_id=" + agentID
	do := func(method, path string, body any) testResponse {
		t.Helper()
		return call(t, f.app, method, base+path+q, tok, body)
	}
	plain := map[string]any{"enabled": true, "default_ingress": "deny", "default_egress": "allow"}
	with := func(value string) map[string]any {
		return map[string]any{"enabled": true, "default_ingress": "deny", "default_egress": "allow", "other_protocols_ingress": value}
	}
	coverage := func() []any {
		t.Helper()
		r := do(http.MethodGet, "status", nil)
		wantStatus(t, "status", r, fiber.StatusOK, "")
		notes, _ := r.body["coverage_warnings"].([]any)
		return notes
	}

	r := do(http.MethodPut, "port-policies/config", plain)
	wantStatus(t, "old client", r, fiber.StatusOK, "")
	if len(warningCodes(r)) != 0 || strings.Contains(stored(), "other_protocols") || len(coverage()) != 1 {
		t.Fatalf("an update without the field changed something: %s %s %v", r.raw, stored(), coverage())
	}

	wantStatus(t, "bad value", do(http.MethodPut, "port-policies/config", with("drop")), fiber.StatusBadRequest, "OTHER_PROTOCOLS_INVALID")
	r = do(http.MethodPut, "port-policies/config", with("essential"))
	wantStatus(t, "essential", r, fiber.StatusOK, "")
	if got := strings.Join(warningCodes(r), ","); got != "OTHER_PROTOCOLS_TUNNEL,OTHER_PROTOCOLS_UNSUPPORTED" || r.body["other_protocols_ingress"] != "essential" {
		t.Fatalf("essential: %s", r.raw)
	}
	if notes := coverage(); len(notes) != 2 {
		t.Fatalf("coverage notes: %v", notes)
	}
	r = do(http.MethodPut, "port-policies/config", plain)
	wantStatus(t, "update without the field", r, fiber.StatusOK, "")
	if r.body["other_protocols_ingress"] != "essential" {
		t.Fatalf("stored value lost: %s", r.raw)
	}

	rule := func(proto, action string) map[string]any {
		return map[string]any{"port": 0, "proto": proto, "direction": "ingress", "action": action}
	}
	wantStatus(t, "drop protocol", do(http.MethodPost, "port-policies", rule("icmp", "drop")), fiber.StatusBadRequest, "PORT_POLICY_INVALID")
	wantStatus(t, "tcp without port", do(http.MethodPost, "port-policies", rule("tcp", "allow")), fiber.StatusBadRequest, "PORT_POLICY_INVALID")
	r = do(http.MethodPost, "port-policies", rule("47", "allow"))
	wantStatus(t, "protocol rule", r, fiber.StatusOK, "")
	if strings.Join(warningCodes(r), ",") != "OTHER_PROTOCOLS_UNSUPPORTED" {
		t.Fatalf("protocol rule warnings: %s", r.raw)
	}

	report(`["other_protocols"]`)
	r = do(http.MethodGet, "port-policies", nil)
	wantStatus(t, "list", r, fiber.StatusOK, "")
	if r.body["other_protocols_supported"] != true || !strings.Contains(r.raw, `"proto":"gre"`) {
		t.Fatalf("list: %s", r.raw)
	}
	if notes := coverage(); len(notes) != 1 {
		t.Fatalf("coverage notes after the update: %v", notes)
	}
	wantStatus(t, "remove by number", do(http.MethodDelete, "port-policies", map[string]any{"port": 0, "proto": "47"}), fiber.StatusOK, "")
	r = do(http.MethodPut, "port-policies/config", with("allow"))
	wantStatus(t, "back to allow", r, fiber.StatusOK, "")
	if _, ok := r.body["other_protocols_ingress"]; ok || strings.Contains(stored(), "other_protocols") || strings.Contains(stored(), `"gre"`) {
		t.Fatalf("allow is stored as absent: %s %s", r.raw, stored())
	}
}
