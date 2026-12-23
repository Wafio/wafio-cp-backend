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
