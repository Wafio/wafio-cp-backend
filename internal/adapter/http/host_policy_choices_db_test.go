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

// The note for an agent that gets the policy without the protocol parts needs an agent that
// reported something, and a part that would act. Single-host and multi-host writes agree.
func TestDBHostOtherProtocolsNoteNeedsAnOlderAgent(t *testing.T) {
	f := newDBFixture(t)
	hostID, agentID := f.fleetHost(t, "fw-note")
	ctx := context.Background()
	set := func(hostInfo any, state string) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, `UPDATE agents SET host_info = $2::jsonb, desired_state = $3::jsonb WHERE id = $1`,
			agentID, hostInfo, state); err != nil {
			t.Fatal(err)
		}
	}
	const state = `{"config":{"global":{"enabled":true,"enable_conntrack":true}},
		"port_policy_config":{"enabled":true,"default_ingress":"deny","default_egress":"allow"},
		"port_policies":[{"port":22,"proto":"tcp","direction":"ingress","action":"allow"}]}`
	config := "/api/projects/" + f.project + "/host/port-policies/config?agent_id=" + agentID
	noted := func(method, path string, body any) bool {
		t.Helper()
		r := call(t, f.app, method, path, f.tokens["memberA"], body)
		wantStatus(t, path, r, fiber.StatusOK, "")
		return strings.Contains(r.raw, "OTHER_PROTOCOLS_UNSUPPORTED")
	}
	essential := map[string]any{"enabled": true, "default_ingress": "deny", "default_egress": "allow", "other_protocols_ingress": "essential"}
	bulk := func() bool {
		t.Helper()
		return noted(http.MethodPost, "/api/projects/"+f.project+"/hosts/apply/firewall", map[string]any{
			"targets": map[string]any{"host_ids": []string{hostID}}, "op": "port_policies.add",
			"policies": []map[string]any{{"port": 0, "proto": "gre", "action": "allow"}}})
	}
	for _, tc := range []struct {
		name     string
		hostInfo any
		want     bool
	}{
		{"never reported", nil, false},
		{"older agent", `{"ssh_ports":[22]}`, true},
		{"current agent", `{"ssh_ports":[22],"firewall_features":["other_protocols"]}`, false},
	} {
		set(tc.hostInfo, state)
		if got := noted(http.MethodPut, config, essential); got != tc.want {
			t.Errorf("%s, single host: note %t", tc.name, got)
		}
		set(tc.hostInfo, state)
		if got := bulk(); got != tc.want {
			t.Errorf("%s, many hosts: note %t", tc.name, got)
		}
	}
	// A lapsed rule under a port policy that is off changes nothing on any agent.
	set(`{"ssh_ports":[22]}`, `{"port_policy_config":{"enabled":false,"default_ingress":"allow","default_egress":"allow"},
		"port_policies":[{"port":0,"proto":"gre","direction":"ingress","action":"allow","expires_at":"2020-01-01T00:00:00Z"}]}`)
	if noted(http.MethodPut, config, map[string]any{"enabled": false, "default_ingress": "allow", "default_egress": "allow"}) {
		t.Error("expired rule: note")
	}
}

// Both status reads carry the list, and the trace status the coverage key, also before the agent
// sent any status: a client tells a control plane without the field from an agent that is away.
func TestDBHostStatusReadsCarryTheNotes(t *testing.T) {
	f := newDBFixture(t)
	agentID := f.registerAgent(t, "owner", "status-notes", "host")
	get := func(path string) string {
		t.Helper()
		r := call(t, f.app, http.MethodGet, "/api/projects/"+f.project+"/host/"+path+"?agent_id="+agentID, f.tokens["owner"], nil)
		wantStatus(t, path, r, fiber.StatusOK, "")
		return r.raw
	}
	for _, tc := range []struct {
		when, status    string
		firewall, trace bool // never reported
	}{
		{"never reported", "", true, true},
		{"trace only", `{"trace":{"running":true}}`, true, false},
		{"reported", `{"ebpf":{"running":true},"trace":{"running":true}}`, false, false},
	} {
		if tc.status != "" {
			if _, err := f.repo.DB.Exec(context.Background(),
				`UPDATE agents SET last_status_json = $2::jsonb WHERE id = $1`, agentID, tc.status); err != nil {
				t.Fatal(err)
			}
		}
		got := get("status")
		if !strings.Contains(got, `"coverage_warnings":[]`) || strings.Contains(got, `"never_reported":true`) != tc.firewall ||
			strings.Contains(got, `"running":false`) != tc.firewall {
			t.Errorf("%s firewall: %s", tc.when, got)
		}
		got = get("trace/status")
		if !strings.Contains(got, `"coverage_warnings":[]`) || !strings.Contains(got, `"enforcement_coverage_supported":null`) ||
			strings.Contains(got, `"never_reported":true`) != tc.trace {
			t.Errorf("%s trace: %s", tc.when, got)
		}
	}
}

// control_plane_egress: a stored policy without it reads back as it was, an update without the
// field keeps the stored value, and an agent without the feature is reported.
func TestDBHostFirewallControlPlaneEgress(t *testing.T) {
	f := newDBFixture(t)
	tok := f.tokens["owner"]
	agentID := f.registerAgent(t, "owner", "fw-cp-egress", "host")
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
	exec(`UPDATE agents SET last_status_json = '{"ebpf":{"running":true,"coverage_warnings":[]}}',
		desired_state = '{"config":{"global":{"enabled":true,"enable_conntrack":true}},
		"port_policy_config":{"enabled":true,"default_ingress":"allow","default_egress":"deny"}}' WHERE id = $1`, agentID)
	stored := func() string {
		t.Helper()
		var raw string
		if err := f.repo.DB.QueryRow(ctx, `SELECT (desired_state->'port_policy_config')::text FROM agents WHERE id = $1`, agentID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	do := func(method, path string, body any) testResponse {
		t.Helper()
		return call(t, f.app, method, "/api/projects/"+f.project+"/host/"+path+"?agent_id="+agentID, tok, body)
	}
	body := func(value ...string) map[string]any {
		m := map[string]any{"enabled": true, "default_ingress": "allow", "default_egress": "deny"}
		if len(value) > 0 {
			m["control_plane_egress"] = value[0]
		}
		return m
	}
	put := func(value ...string) testResponse {
		t.Helper()
		r := do(http.MethodPut, "port-policies/config", body(value...))
		wantStatus(t, "put", r, fiber.StatusOK, "")
		return r
	}
	noted := func(r testResponse) bool { return strings.Contains(r.raw, "CONTROL_PLANE_EGRESS_UNSUPPORTED") }
	note := func() bool {
		t.Helper()
		r := do(http.MethodGet, "status", nil)
		wantStatus(t, "status", r, fiber.StatusOK, "")
		return strings.Contains(r.raw, "who may reach the control plane")
	}

	before := stored()
	r := do(http.MethodGet, "port-policies/config", nil)
	if r.raw != `{"enabled":true,"default_ingress":"allow","default_egress":"deny"}` {
		t.Fatalf("stored policy reads: %s", r.raw)
	}
	if r = put(); noted(r) || stored() != before || note() {
		t.Fatalf("an update without the field changed something: %s %s", r.raw, stored())
	}

	wantStatus(t, "bad value", do(http.MethodPut, "port-policies/config", body("agents")), fiber.StatusBadRequest, "CONTROL_PLANE_EGRESS_INVALID")
	if stored() != before {
		t.Fatalf("a refused value was stored: %s", stored())
	}

	if r = put("agents_only"); !noted(r) || !note() {
		t.Fatalf("agents_only on an older agent: %s", r.raw)
	}
	if r = put(); r.body["control_plane_egress"] != "agents_only" {
		t.Fatalf("stored value lost: %s", r.raw)
	}
	r = do(http.MethodGet, "port-policies", nil)
	if r.body["control_plane_egress_supported"] != false {
		t.Fatalf("list, older agent: %s", r.raw)
	}

	report(`["control_plane_egress"]`)
	r = do(http.MethodGet, "port-policies", nil)
	if r.body["control_plane_egress_supported"] != true {
		t.Fatalf("list: %s", r.raw)
	}
	if r = put(); noted(r) || note() {
		t.Fatalf("note for an agent that applies it: %s", r.raw)
	}

	report(`[]`)
	if r = put("any_process"); noted(r) || note() || !strings.Contains(stored(), `"any_process"`) {
		t.Fatalf("any_process: %s %s", r.raw, stored())
	}
	if r = put(); r.body["control_plane_egress"] != "any_process" {
		t.Fatalf("explicit any_process lost: %s", r.raw)
	}
}

// Under agents_only a rule for the control-plane port is reported in place of the missing rule, on
// single-host writes and in a dry run over many hosts, unless the agent ignores the choice.
func TestDBHostControlPlaneRuleWarnings(t *testing.T) {
	f := newDBFixture(t)
	hostID, agentID := f.fleetHost(t, "fw-cp-rule")
	set := func(hostInfo any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(context.Background(), `UPDATE agents SET host_info = $2::jsonb,
			desired_state = '{"config":{"global":{"enabled":true,"enable_conntrack":true}}}' WHERE id = $1`, agentID, hostInfo); err != nil {
			t.Fatal(err)
		}
	}
	host := "/api/projects/" + f.project + "/host/"
	send := func(method, path string, body any) string {
		t.Helper()
		r := call(t, f.app, method, path, f.tokens["memberA"], body)
		wantStatus(t, path, r, fiber.StatusOK, "")
		var got string
		for _, code := range []string{"EGRESS_CONTROL_PLANE_RULE_MISSING", "EGRESS_CONTROL_PLANE_RULE_OPEN"} {
			if strings.Contains(r.raw, code) {
				got += strings.TrimPrefix(code, "EGRESS_CONTROL_PLANE_RULE_")
			}
		}
		return got
	}
	config := map[string]any{"enabled": true, "default_ingress": "allow", "default_egress": "deny", "control_plane_egress": "agents_only"}
	rule := map[string]any{"port": 9090, "proto": "tcp", "direction": "egress", "action": "allow"}
	for _, tc := range []struct {
		name          string
		hostInfo      any
		without, with string
	}{
		{"never reported", nil, "", "OPEN"},
		{"older agent", `{"ssh_ports":[22]}`, "MISSING", ""},
		{"current agent", `{"ssh_ports":[22],"firewall_features":["control_plane_egress"]}`, "", "OPEN"},
	} {
		set(tc.hostInfo)
		if got := send(http.MethodPut, host+"port-policies/config?agent_id="+agentID, config); got != tc.without {
			t.Errorf("%s, no rule: %q", tc.name, got)
		}
		if got := send(http.MethodPost, "/api/projects/"+f.project+"/hosts/apply/firewall", map[string]any{
			"targets": map[string]any{"host_ids": []string{hostID}}, "op": "port_policies.add",
			"policies": []map[string]any{rule}, "dry_run": true}); got != tc.with {
			t.Errorf("%s, dry run of the rule: %q", tc.name, got)
		}
		if got := send(http.MethodPost, host+"port-policies?agent_id="+agentID, rule); got != tc.with {
			t.Errorf("%s, rule added: %q", tc.name, got)
		}
	}
}
