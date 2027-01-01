package handlers

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Against the database: no kind of rule is saved over 256 KB, and one that was stored larger can still be saved, not grow.
func TestDBLargeRulesAreRefusedAndStoredOnesStay(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	repo, err := repository.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	if _, err := repo.DB.Exec(ctx, `UPDATE projects SET description = '' WHERE id = $1`, project); err != nil {
		t.Fatal(err)
	}
	var appID string
	if err := repo.DB.QueryRow(ctx, `INSERT INTO apps (project_id, name) VALUES ($1, 'rule-size') RETURNING id`, project).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	host, _, err := repo.Host.Create(ctx, user, project, "rule-size", nil)
	if err != nil {
		t.Fatal(err)
	}
	var agent string
	if err := repo.DB.QueryRow(ctx, `INSERT INTO agents (user_id, project_id, name, kind) VALUES ($1, $2, 'rule-size', 'host') RETURNING id`, user, project).Scan(&agent); err != nil {
		t.Fatal(err)
	}

	app := fiber.New()
	app.Use(func(c fiber.Ctx) error {
		c.Locals(auth.UserIDKey, user)
		c.Locals("user_id", user)
		c.Locals("project_role", "owner")
		return c.Next()
	})
	policy := &HostPolicyHandler{Repo: repo}
	app.Post("/api/projects/:id/host/trace/policies", policy.CreatePolicy)
	app.Put("/api/projects/:id/host/trace/policies/:policyId", policy.UpdatePolicy)
	custom, runtime, chain := &WafCustomRulesHandler{Repo: repo}, &DetectionRulesHandler{Repo: repo}, &CorrelationRulesHandler{Repo: repo}
	app.Post("/api/projects/:id/apps/:appId/custom-rules", custom.Create)
	app.Put("/api/projects/:id/apps/:appId/custom-rules/:ruleId", custom.Update)
	app.Post("/api/projects/:id/host/trace/rules", runtime.Create)
	app.Put("/api/projects/:id/host/trace/rules/:ruleId", runtime.Update)
	app.Post("/api/projects/:id/correlation-rules", chain.Create)
	app.Put("/api/projects/:id/correlation-rules/:ruleId", chain.Update)

	const small, large = 10, 300 << 10
	for _, kind := range []struct{ name, path, query, table, column, where, body string }{
		{"custom rule", "/apps/" + appID + "/custom-rules", "", "waf_custom_rules", "conditions::jsonb", "id::text",
			`{"name":"n","mode":"gui","action":"log","enabled":false,"conditions":[{"field":"header:%s","operator":"equals","value":"1"}]}`},
		{"runtime rule", "/host/trace/rules", "?host_id=" + host.ID, "trace_detection_rules", "conditions::jsonb", "id::text",
			`{"host_id":"` + host.ID + `","name":"n","action":"suppress","enabled":false,"conditions":[{"field":"comm","op":"eq","value":"%s"}]}`},
		{"correlation rule", "/correlation-rules", "", "correlation_rules", "stages::jsonb", "id::text",
			`{"name":"n","enabled":false,"entity":"process","max_span_ms":60000,"stages":[{"within":0,"conditions":[{"field":"comm","op":"eq","value":"%s"}]},{"within":1000000000,"conditions":[{"field":"comm","op":"eq","value":"b"}]}]}`},
		{"runtime policy", "/host/trace/policies", "?agent_id=" + agent, "ebpf_trace_policies", "description::text", "policy_id::text",
			`{"name":"n","action":"alert","enabled":false,"description":"%s"}`},
	} {
		body := func(n int) string { return fmt.Sprintf(kind.body, strings.Repeat("a", n)) }
		save := func(method, path string, n, want int) map[string]any {
			t.Helper()
			status, got := doJSON(t, app, method, "/api/projects/"+project+path, "", body(n))
			if status != want {
				t.Fatalf("%s: %s with %d bytes: %d %.200v, want %d", kind.name, method, n, status, got["error"], want)
			}
			if text, _ := got["error"].(string); want == fiber.StatusBadRequest && !strings.Contains(text, "larger than 256 KB") {
				t.Errorf("%s: %s is refused for %q", kind.name, method, text)
			}
			return got
		}
		save("POST", kind.path+kind.query, large, fiber.StatusBadRequest)
		id := fmt.Sprint(save("POST", kind.path+kind.query, small, fiber.StatusCreated)["id"])
		one := kind.path + "/" + id + kind.query
		save("PUT", one, large, fiber.StatusBadRequest)
		column, as, _ := strings.Cut(kind.column, "::")
		if _, err := repo.DB.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %[2]s = replace(%[2]s::text, repeat('a', %d), repeat('a', %d))::%s WHERE %s = $1`,
			kind.table, column, small, large, as, kind.where), id); err != nil {
			t.Fatal(err)
		}
		save("PUT", one, large, fiber.StatusOK)
		save("PUT", one, large+4<<10, fiber.StatusBadRequest)
		if kind.name == "custom rule" {
			for _, patch := range []string{`{"enabled":true}`, `{"enabled":false}`, `{"priority":100000}`} {
				if status, got := doJSON(t, app, "PUT", "/api/projects/"+project+one, "", patch); status != fiber.StatusOK {
					t.Errorf("%s of a stored large rule: %d %v", patch, status, got["error"])
				}
			}
		}
		save("PUT", one, small, fiber.StatusOK)
	}
}
