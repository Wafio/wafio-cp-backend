package handlers

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/auth"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// Eight correlation rules switched on and off at the same time: the rules in force are the ones the database has enabled.
// They are long, so that reading a set with many of them takes longer than reading a later one without them.
func TestDBCorrelationRulesInForceAreTheStoredOnes(t *testing.T) {
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	repo, err := repository.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	app := fiber.New()
	app.Use(func(c fiber.Ctx) error {
		c.Locals(auth.UserIDKey, user)
		c.Locals("user_id", user)
		c.Locals("project_role", "owner")
		return c.Next()
	})
	chain := &CorrelationRulesHandler{Repo: repo}
	app.Post("/api/projects/:id/correlation-rules", chain.Create)
	app.Put("/api/projects/:id/correlation-rules/:ruleId", chain.Update)
	path := "/api/projects/" + project + "/correlation-rules"

	var ids [8]string
	for i := range ids {
		status, got := doJSON(t, app, "POST", path, "", fmt.Sprintf(`{"name":"chain %[1]d","enabled":true,"entity":"process","max_span_ms":60000,"stages":[`+
			`{"within":0,"conditions":[{"field":"comm","op":"eq","value":"first-%[1]d"}]},{"within":1000000000,"conditions":[{"field":"comm","op":"eq","value":"second-%[1]d"},{"field":"comm","op":"neq","value":"%[2]s"}]}]}`, i, strings.Repeat("x", 100_000)))
		if status != fiber.StatusCreated {
			t.Fatalf("create: %d %v", status, got)
		}
		ids[i] = fmt.Sprint(got["id"])
	}
	pid, at := uint32(1000), time.Now()
	inForce := func(i int) bool {
		pid++
		var done []string
		for _, comm := range []string{"first", "second"} {
			at = at.Add(time.Millisecond)
			done = application.Correlations().Evaluate(project, application.CorrelationEvent{
				EventName: "execve", Comm: fmt.Sprintf("%s-%d", comm, i), PID: pid, ProcessStartNS: uint64(pid), Timestamp: at,
			})
		}
		return slices.Contains(done, ids[i])
	}
	wrong := 0
	const rounds = 40
	for round := range rounds {
		on := round%2 == 1
		var saves sync.WaitGroup
		for _, id := range ids {
			saves.Go(func() {
				if status, got := doJSON(t, app, "PUT", path+"/"+id, "", fmt.Sprintf(`{"enabled":%t}`, on)); status != fiber.StatusOK {
					t.Errorf("save: %d %v", status, got)
				}
			})
		}
		saves.Wait()
		for i := range ids {
			if inForce(i) != on {
				wrong++
				t.Logf("round %d: chain %d is in force: %t, stored: %t", round, i, !on, on)
			}
		}
	}
	if wrong > 0 {
		t.Errorf("%d times in %d rounds a chain was in force that the database has off, or the reverse", wrong, rounds)
	}
}
