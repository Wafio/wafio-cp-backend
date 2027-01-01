package handlers

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

type pushedProjects chan string

func (p pushedProjects) PushBundleToProject(project string) { p <- project }

// The agent of a deleted application is told, whichever address deletes it.
func TestDBDeletedAppReachesItsAgent(t *testing.T) {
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
	var agent string
	if err := repo.DB.QueryRow(ctx, `INSERT INTO agents (user_id, project_id, name, kind) VALUES ($1, $2, 'edge-delete', 'waf') RETURNING id`, user, project).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	pushed := make(pushedProjects, 4)
	app := fiber.New()
	app.Use(func(c fiber.Ctx) error {
		c.Locals(auth.UserIDKey, user)
		c.Locals("user_id", user)
		c.Locals("project_role", "owner")
		return c.Next()
	})
	app.Delete("/api/projects/:id/apps/:appId", (&AppsHandler{Repo: repo, AgentServer: pushed}).Delete)
	app.Delete("/api/projects/:id/agents/:agentId/routes/:appId", (&WAFAgentHandler{Repo: repo, AgentServer: pushed}).DeleteAgentRoute)
	for _, path := range []string{"/apps/", "/agents/" + agent + "/routes/"} {
		var id string
		if err := repo.DB.QueryRow(ctx, `INSERT INTO apps (project_id, name) VALUES ($1, 'gone') RETURNING id`, project).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.DB.Exec(ctx, `INSERT INTO waf_agent_apps (agent_id, app_id) VALUES ($1, $2)`, agent, id); err != nil {
			t.Fatal(err)
		}
		if err := repo.WAF.BumpBundleGeneration(ctx, agent); err != nil {
			t.Fatal(err)
		}
		before, err := repo.WAF.GetBundleGeneration(ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		if status, got := doJSON(t, app, "DELETE", "/api/projects/"+project+path+id, "", ""); status != fiber.StatusOK {
			t.Fatalf("%s: %d %v", path, status, got)
		}
		if after, err := repo.WAF.GetBundleGeneration(ctx, agent); err != nil || after <= before {
			t.Errorf("%s: generation %d after the delete, %d before, %v", path, after, before, err)
		}
		select {
		case got := <-pushed:
			if got != project {
				t.Errorf("%s: pushed to %s", path, got)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: nothing was sent to the agent", path)
		}
	}
}
