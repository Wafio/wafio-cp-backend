package httpadapter

import (
	"context"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// enforcement_coverage: standard unless chosen, kept by an update that does not name it.
func TestDBTracePolicyEnforcementCoverage(t *testing.T) {
	f := newDBFixture(t)
	tok := f.tokens["owner"]
	agentID := f.registerAgent(t, "owner", "trace-coverage", "host")
	base := "/api/projects/" + f.project + "/host/trace/policies"
	q := "?agent_id=" + agentID
	body := func(coverage ...string) map[string]any {
		m := map[string]any{"name": "kill-nc", "action": "kill", "enabled": true, "match_comm": "netcat", "event_types": []string{"execve"}}
		if len(coverage) > 0 {
			m["enforcement_coverage"] = coverage[0]
		}
		return m
	}
	stored := func() string {
		t.Helper()
		rows, err := f.repo.EBPF.ListTracePoliciesByAgent(context.Background(), agentID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("rows: %v %v", rows, err)
		}
		return rows[0].EnforcementCoverage
	}

	created := call(t, f.app, http.MethodPost, base+q, tok, body())
	wantStatus(t, "create", created, fiber.StatusCreated, "")
	if _, ok := created.body["enforcement_coverage"]; ok || stored() != "standard" {
		t.Fatalf("create without the field: %s, stored %q", created.raw, stored())
	}
	one := base + "/1" + q
	wantStatus(t, "bad value", call(t, f.app, http.MethodPut, one, tok, body("max")), fiber.StatusBadRequest, "BAD_REQUEST")
	for _, step := range []struct {
		name         string
		sent         []string
		shown, saved string
	}{
		{"full", []string{"full"}, "full", "full"},
		{"update without the field", nil, "full", "full"},
		{"empty", []string{""}, "full", "full"},
		{"standard", []string{"standard"}, "", "standard"},
	} {
		r := call(t, f.app, http.MethodPut, one, tok, body(step.sent...))
		wantStatus(t, step.name, r, fiber.StatusOK, "")
		if got, _ := r.body["enforcement_coverage"].(string); got != step.shown || stored() != step.saved {
			t.Fatalf("%s: %s, stored %q", step.name, r.raw, stored())
		}
	}
}

// A bulk replace copies the choice of a source host; an inline policy without the field keeps
// the target's.
func TestDBBulkTraceApplyEnforcementCoverage(t *testing.T) {
	f := newDBFixture(t)
	source, sourceAgent := f.fleetHost(t, "cov-source")
	target, targetAgent := f.fleetHost(t, "cov-target")
	p := "/api/projects/" + f.project
	policy := func(coverage string) map[string]any {
		m := map[string]any{"name": "kill-nc", "action": "kill", "enabled": true, "match_comm": "netcat", "event_types": []string{"execve"}}
		if coverage != "" {
			m["enforcement_coverage"] = coverage
		}
		return m
	}
	for agent, coverage := range map[string]string{sourceAgent: "", targetAgent: "full"} {
		r := call(t, f.app, http.MethodPost, p+"/host/trace/policies?agent_id="+agent, f.tokens["memberA"], policy(coverage))
		wantStatus(t, "create", r, fiber.StatusCreated, "")
	}
	apply := func(from map[string]any, want string) {
		t.Helper()
		from["targets"] = map[string]any{"host_ids": []string{target}}
		from["on_conflict"] = "replace"
		r := call(t, f.app, http.MethodPost, p+"/hosts/apply/trace-policies", f.tokens["memberA"], from)
		wantStatus(t, "apply", r, fiber.StatusOK, "")
		rows, err := f.repo.EBPF.ListTracePoliciesByAgent(context.Background(), targetAgent)
		if err != nil || len(rows) != 1 || rows[0].EnforcementCoverage != want {
			t.Fatalf("target coverage, want %s: %v %v %s", want, rows, err, r.raw)
		}
	}
	apply(map[string]any{"policies": []any{policy("")}}, "full")
	apply(map[string]any{"source": map[string]any{"host_id": source, "policy_ids": []int{1}}}, "standard")
}
