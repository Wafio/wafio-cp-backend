package httpadapter

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// A write without geo.block_unknown_country keeps what is stored, for a project and for an application's own
// policy. A policy with nothing stored gets true, as a new project does.
func TestDBSaveKeepsCountryChoice(t *testing.T) {
	f := newMaintenanceFixture(t)
	project := "/api/projects/" + f.project + "/config"
	app := "/api/projects/" + f.project + "/agents/" + f.agentID + "/routes/" + f.appID + "/config"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(context.Background(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// save writes rules and returns geo.block_unknown_country as it is stored then.
	save := func(url string, rules map[string]any) any {
		t.Helper()
		revision := call(t, f.app, http.MethodGet, url, f.tokens["owner"], nil).body["config_revision"]
		if revision == nil { // no stored policy
			revision = 0
		}
		r := call(t, f.app, http.MethodPut, url, f.tokens["owner"], map[string]any{"expected_revision": revision, "rules_json": rules})
		wantStatus(t, "save", r, fiber.StatusOK, "")
		doc, _ := call(t, f.app, http.MethodGet, url, f.tokens["owner"], nil).body["rules_json"].(map[string]any)
		geo, _ := doc["geo"].(map[string]any)
		return geo["block_unknown_country"]
	}
	without := map[string]any{"geo": map[string]any{"allow_countries": []string{"ID"}}}
	choose := func(on bool) map[string]any {
		return map[string]any{"geo": map[string]any{"block_unknown_country": on}}
	}
	check := func(step string, got, want any) {
		t.Helper()
		if got != want {
			t.Errorf("%s: stored %v, want %v", step, got, want)
		}
	}

	exec(`DELETE FROM project_configs WHERE project_id = $1`, f.project)
	check("a policy with nothing stored", save(project, without), true)
	check("turned off", save(project, choose(false)), false)
	check("off, not named", save(project, without), false)
	check("turned on", save(project, choose(true)), true)
	check("on, no geo at all", save(project, map[string]any{}), true)
	check("an application's first policy, project on", save(app, without), true)

	// Stored before the key existed.
	exec(`DELETE FROM app_configs WHERE app_id = $1`, f.appID)
	exec(`UPDATE project_configs SET rules_json = '{}' WHERE project_id = $1`, f.project)
	check("stored project policy", save(project, without), nil)
	check("an application's first policy, project without the key", save(app, without), nil)
	check("stored application policy", save(app, without), nil)
}

// A write that does not name good_bots, page_status or the flood limit per address keeps the stored values.
func TestDBSaveKeepsBotSettings(t *testing.T) {
	f := newMaintenanceFixture(t)
	project := "/api/projects/" + f.project + "/config"
	app := "/api/projects/" + f.project + "/agents/" + f.agentID + "/routes/" + f.appID + "/config"
	save := func(url string, rules map[string]any) map[string]any {
		t.Helper()
		revision := call(t, f.app, http.MethodGet, url, f.tokens["owner"], nil).body["config_revision"]
		if revision == nil {
			revision = 0
		}
		r := call(t, f.app, http.MethodPut, url, f.tokens["owner"], map[string]any{"expected_revision": revision, "rules_json": rules})
		wantStatus(t, "save", r, fiber.StatusOK, "")
		doc, _ := call(t, f.app, http.MethodGet, url, f.tokens["owner"], nil).body["rules_json"].(map[string]any)
		return doc
	}
	var fresh map[string]any
	if err := json.Unmarshal(engine.NewProjectRulesJSON(), &fresh); err != nil {
		t.Fatal(err)
	}
	want := save(project, fresh)

	// What a client that does not know the three keys sends back.
	var old map[string]any
	if err := json.Unmarshal(engine.NewProjectRulesJSON(), &old); err != nil {
		t.Fatal(err)
	}
	delete(old["bot_protection"].(map[string]any), "good_bots")
	delete(old["challenge"].(map[string]any), "page_status")
	delete(old["l7_flood"].(map[string]any), "max_requests_per_address")
	got := save(project, old)

	kept := func(step string, doc map[string]any, section, key string) {
		t.Helper()
		before, _ := want[section].(map[string]any)
		after, _ := doc[section].(map[string]any)
		if before[key] == nil || !reflect.DeepEqual(before[key], after[key]) {
			t.Errorf("%s: %s.%s stored %v, want %v", step, section, key, after[key], before[key])
		}
	}
	for section, key := range map[string]string{"bot_protection": "good_bots", "challenge": "page_status", "l7_flood": "max_requests_per_address"} {
		kept("project", got, section, key)
	}

	// A policy that has no bot_protection section keeps the list, the application's first one too.
	without := map[string]any{"l7_flood": map[string]any{"enabled": false}}
	kept("first application policy", save(app, without), "bot_protection", "good_bots")
	kept("project without the section", save(project, without), "bot_protection", "good_bots")
}
