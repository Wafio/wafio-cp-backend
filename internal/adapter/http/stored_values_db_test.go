package httpadapter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// What a project or a rule already stores is saved again though a later limit refuses it as new.
func TestDBStoredValuesOverTheLimitsSaveAgain(t *testing.T) {
	f := newDBFixture(t)
	ctx := context.Background()
	tok := f.tokens["owner"]
	agentID, appID := createTestRoute(t, f, "stored-values", 8284, nil)

	heavy := "[" + strings.Repeat("A-\U0001e942", 34) + "]"
	policy := func(paths ...string) map[string]any {
		list := []any{}
		for _, p := range paths {
			list = append(list, map[string]any{"path": p, "match": "regex"})
		}
		return map[string]any{"path_exceptions": list,
			"bot_protection": map[string]any{"mode": "log", "ua_blocklist": []any{"("}}}
	}
	raw, err := json.Marshal(policy(heavy))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.repo.Project.UpsertConfig(ctx, f.project, raw, 2); err != nil {
		t.Fatal(err)
	}

	projectURL := "/api/projects/" + f.project + "/config"
	appURL := "/api/projects/" + f.project + "/agents/" + agentID + "/routes/" + appID + "/config"
	// The app has no config of its own first, so it runs the project's values.
	for _, url := range []string{appURL, appURL, projectURL, projectURL} {
		cur := call(t, f.app, http.MethodGet, url, tok, nil)
		revision, _ := cur.body["config_revision"].(float64)
		put := func(rev float64, rules map[string]any) testResponse {
			return call(t, f.app, http.MethodPut, url, tok, map[string]any{"expected_revision": rev, "rules_json": rules})
		}
		worse := put(revision, policy(heavy, heavy+"x"))
		wantStatus(t, "one more bad path "+url, worse, fiber.StatusBadRequest, "INVALID_RULES")
		if msg, _ := worse.body["error"].(string); !strings.Contains(msg, "path_exceptions[1].path") {
			t.Errorf("error %q does not name the new path", msg)
		}
		wantStatus(t, "stale revision "+url, put(revision+1, policy(heavy)), fiber.StatusConflict, "CONFIG_CONFLICT")
		edited := policy(heavy)
		edited["geo"] = map[string]any{"block_countries": []any{"ID"}}
		wantStatus(t, "unrelated edit "+url, put(revision, edited), fiber.StatusOK, "")
	}

	cond := domain.CustomRuleCondition{Field: "path", Operator: "matches", Value: heavy}
	created, err := f.repo.WafCustomRules.Create(ctx, appID, domain.CustomRule{Name: "stored", Enabled: true,
		Mode: "gui", Action: "block", ConditionLogic: "and", Conditions: []domain.CustomRuleCondition{cond}})
	if err != nil {
		t.Fatal(err)
	}
	rulesURL := "/api/projects/" + f.project + "/apps/" + appID + "/custom-rules"
	list := call(t, f.app, http.MethodGet, rulesURL, tok, nil)
	if strings.Contains(string(list.raw), "regex_error") && !strings.Contains(string(list.raw), `"regex_error":""`) {
		t.Errorf("the stored rule shows a regex_error: %s", list.raw)
	}
	ruleBody := func(conds ...any) map[string]any {
		return map[string]any{"name": "renamed", "mode": "gui", "action": "block", "condition_logic": "and", "conditions": conds}
	}
	old := map[string]any{"field": "path", "operator": "matches", "value": heavy}
	added := map[string]any{"field": "path", "operator": "matches", "value": heavy + "x"}
	url := rulesURL + "/" + created.ID
	wantStatus(t, "rename", call(t, f.app, http.MethodPut, url, tok, ruleBody(old)), fiber.StatusOK, "")
	wantStatus(t, "patch", call(t, f.app, http.MethodPut, url, tok, map[string]any{"conditions": []any{old}}), fiber.StatusOK, "")
	worse := call(t, f.app, http.MethodPut, url, tok, ruleBody(old, added))
	if msg, _ := worse.body["error"].(string); worse.status != fiber.StatusBadRequest || !strings.Contains(msg, "condition 2") {
		t.Errorf("one more bad condition: %s", worse.raw)
	}

	// The same over HTTP: the row is saved between the handler's read and its write.
	db, err := pgx.Connect(ctx, os.Getenv("TEST_DB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	other, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Exec(ctx, `UPDATE waf_custom_rules SET updated_at = now() WHERE id = $1`, created.ID); err != nil {
		t.Fatal(err)
	}
	committed := make(chan error, 1)
	go func() { committed <- commitOnceBlocking(ctx, other) }()
	wantStatus(t, "over a later save", call(t, f.app, http.MethodPut, url, tok, ruleBody(old)), fiber.StatusConflict, "CONFIG_CONFLICT")
	if err := <-committed; err != nil {
		t.Fatal(err)
	}

	// A save that relies on stored values does not overwrite a rule saved since it was read.
	since := created.UpdatedAt.Add(-time.Second)
	if _, err := f.repo.WafCustomRules.Update(ctx, appID, created.ID, *created, &since); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("update over a later save: %v, want pgx.ErrNoRows", err)
	}
}

// commitOnceBlocking commits tx once another session waits for one of its locks, or after 3 s.
func commitOnceBlocking(ctx context.Context, tx pgx.Tx) error {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var waiting bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting)
		if err != nil {
			return errors.Join(err, tx.Rollback(ctx))
		}
		if waiting {
			break
		}
	}
	return tx.Commit(ctx)
}
