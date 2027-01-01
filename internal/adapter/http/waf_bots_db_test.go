package httpadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// The bad bot card of an application: its numbers and programs, the notice on the application list, the
// switch, "this was a real visitor" and the search by request ID, with the role each one needs.
func TestDBBotProtectionAPI(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	project := "/api/projects/" + f.project
	app := project + "/apps/" + f.appID
	decide := func(d repository.WAFDecision) {
		t.Helper()
		d.ProjectID, d.AgentID, d.AppID, d.EventTime = f.project, f.agentID, f.appID, time.Now()
		if err := f.repo.WAF.InsertDecisions(ctx, []repository.WAFDecision{d}); err != nil {
			t.Fatal(err)
		}
	}
	decide(repository.WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: "id.attack_tool:100", UserAgent: "curl/8",
		RemoteAddr: "192.0.2.1", RequestID: "REQUEST001", SignedIn: true})
	decide(repository.WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: "id.headless:100", UserAgent: "bingbot/2.0", RemoteAddr: "192.0.2.2"})

	card := func(as string) testResponse {
		t.Helper()
		r := call(t, f.app, http.MethodGet, app+"/bots", f.tokens[as], nil)
		wantStatus(t, "card", r, fiber.StatusOK, "")
		return r
	}
	appList := func() string {
		t.Helper()
		r := call(t, f.app, http.MethodGet, project+"/apps?bot_notices=true", f.tokens["viewer"], nil)
		wantStatus(t, "apps", r, fiber.StatusOK, "")
		return r.raw
	}
	first := card("viewer")
	for _, part := range []string{`"bot_block":true`, `"agent_bot_score":null`, `"blocked":{"total":2,"signed_in":1`, `"new":true`,
		`"search_engine":"bingbot"`, `"would_be_refused":false`, `"bot_exempt":[]`, `"new":2,`, `"would_be_blocked":{"total":0`} {
		if !strings.Contains(first.raw, part) {
			t.Errorf("card lacks %s: %s", part, first.raw)
		}
	}
	for _, code := range []string{"BOT_PROGRAMS_REFUSED", "BOT_SEARCH_ENGINE_REFUSED"} {
		if !strings.Contains(appList(), code) {
			t.Errorf("app list lacks %s", code)
		}
	}
	// The warnings are read only when asked for.
	if r := call(t, f.app, http.MethodGet, project+"/apps", f.tokens["viewer"], nil); strings.Contains(r.raw, "BOT_") {
		t.Errorf("warnings nobody asked for: %s", r.raw)
	}
	// Somebody who may only read cannot mark, switch or let in.
	wantStatus(t, "viewer marks", call(t, f.app, http.MethodPost, app+"/bots/seen", f.tokens["viewer"], nil), fiber.StatusForbidden, "")
	wantStatus(t, "viewer switches", call(t, f.app, http.MethodPut, app+"/bots", f.tokens["viewer"], map[string]any{"block": false}), fiber.StatusForbidden, "")
	// One address that says it is a search engine, and that the agent later found to be a false crawler: the
	// notice counts both, and looking covers both.
	for _, signs := range []string{"id.attack_tool:100", "id.false_bot:100"} {
		decide(repository.WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: signs, UserAgent: "Googlebot/2.1",
			RemoteAddr: "192.0.2.9"})
	}
	if before := card("viewer").raw; !strings.Contains(before, `"new":4,`) {
		t.Errorf("new before looking: %s", before)
	}
	wantStatus(t, "member marks", call(t, f.app, http.MethodPost, app+"/bots/seen", f.tokens["memberA"], nil), fiber.StatusNoContent, "")
	if list := appList(); strings.Contains(list, "BOT_") {
		t.Errorf("warnings after looking: %s", list)
	}
	if after := card("viewer").raw; strings.Contains(after, `"new":true`) || !strings.Contains(after, `"new":0,`) {
		t.Errorf("still new: %s", after)
	}
	// The application of another project.
	wantStatus(t, "foreign app", call(t, f.app, http.MethodGet, "/api/projects/"+f.other+"/apps/"+f.appID+"/bots", f.tokens["memberB"], nil),
		fiber.StatusNotFound, "")

	for _, body := range []any{map[string]any{}, map[string]any{"block": "yes"}} {
		wantStatus(t, "bad switch", call(t, f.app, http.MethodPut, app+"/bots", f.tokens["memberA"], body), fiber.StatusBadRequest, "BOT_BLOCK_INVALID")
	}
	off := call(t, f.app, http.MethodPut, app+"/bots", f.tokens["memberA"], map[string]any{"block": nil})
	wantStatus(t, "record only", off, fiber.StatusOK, "")
	if _, stored := storedProxyConfig(t, f.dbFixture, f.appID)["bot_block"]; stored {
		t.Error("bot_block is still stored")
	}
	decide(repository.WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, UserAgent: "another", RemoteAddr: "192.0.2.3"})
	if list := appList(); strings.Contains(list, "BOT_") {
		t.Errorf("a record only app has warnings: %s", list)
	}
	if quiet := card("viewer").raw; !strings.Contains(quiet, `"new":0,`) {
		t.Errorf("a record only app counts new ones: %s", quiet)
	}
	wantStatus(t, "choose only", call(t, f.app, http.MethodPut, app+"/bots", f.tokens["memberA"], map[string]any{"block": false}), fiber.StatusOK, "")

	// The request ID, across the project and in the app's list.
	found := call(t, f.app, http.MethodGet, project+"/waf-events/recent?request_id=REQUEST001", f.tokens["viewer"], nil)
	wantStatus(t, "search", found, fiber.StatusOK, "")
	decisions, _ := found.body["decisions"].([]any)
	if len(decisions) != 1 {
		t.Fatalf("search found %s", found.raw)
	}
	wantStatus(t, "short id", call(t, f.app, http.MethodGet, project+"/waf-events/recent?request_id=abc", f.tokens["viewer"], nil),
		fiber.StatusBadRequest, "WAF_DECISIONS_BAD_REQUEST_ID")
	for query, total := range map[string]float64{"request_id=REQUEST001": 1, "bot=blocked": 5, "bot=would_be_blocked": 0, "bot=blocked&signed_in=true": 1, "sign=id.headless": 1} {
		r := call(t, f.app, http.MethodGet, app+"/waf/decisions?"+query, f.tokens["viewer"], nil)
		wantStatus(t, query, r, fiber.StatusOK, "")
		if r.body["total"] != total {
			t.Errorf("%s: %v rows, want %v", query, r.body["total"], total)
		}
	}
	for query, code := range map[string]string{"request_id=x": "WAF_DECISIONS_BAD_REQUEST_ID", "bot=all": "WAF_DECISIONS_BAD_BOT",
		"sign=A%25": "WAF_DECISIONS_BAD_BOT", "signed_in=maybe": "WAF_DECISIONS_BAD_BOT"} {
		wantStatus(t, query, call(t, f.app, http.MethodGet, app+"/waf/decisions?"+query, f.tokens["viewer"], nil), fiber.StatusBadRequest, code)
	}

	// This was a real visitor.
	row, _ := decisions[0].(map[string]any)
	letIn := func(id any) string {
		return fmt.Sprintf("%s/waf/decisions/%.0f/let-in?recorded_at=%s", app, id, url.QueryEscape(row["recorded_at"].(string)))
	}
	wantStatus(t, "viewer lets in", call(t, f.app, http.MethodPost, letIn(row["id"]), f.tokens["viewer"], nil), fiber.StatusForbidden, "")
	wantStatus(t, "unknown decision", call(t, f.app, http.MethodPost, letIn(float64(999999999)), f.tokens["memberA"], nil), fiber.StatusNotFound, "")
	wantStatus(t, "long note", call(t, f.app, http.MethodPost, letIn(row["id"]), f.tokens["memberA"],
		map[string]any{"note": strings.Repeat("n", 2001)}), fiber.StatusBadRequest, "")
	in := call(t, f.app, http.MethodPost, letIn(row["id"]), f.tokens["memberA"], nil)
	wantStatus(t, "let in", in, fiber.StatusCreated, "")
	if in.body["network"] != "192.0.2.1" {
		t.Errorf("let in %s", in.raw)
	}
	if after := card("viewer").raw; !strings.Contains(after, `"bot_exempt":[{"network":"192.0.2.1"`) {
		t.Errorf("card after letting in: %s", after)
	}
	// "End now" takes that one entry out.
	end := app + "/bots/exempt?network=" + url.QueryEscape("192.0.2.1")
	wantStatus(t, "viewer ends", call(t, f.app, http.MethodDelete, end, f.tokens["viewer"], nil), fiber.StatusForbidden, "")
	wantStatus(t, "foreign end", call(t, f.app, http.MethodDelete, "/api/projects/"+f.other+"/apps/"+f.appID+"/bots/exempt?network=192.0.2.1",
		f.tokens["memberB"], nil), fiber.StatusNotFound, "")
	wantStatus(t, "member ends", call(t, f.app, http.MethodDelete, end, f.tokens["memberA"], nil), fiber.StatusNoContent, "")
	wantStatus(t, "ended", call(t, f.app, http.MethodDelete, end, f.tokens["memberA"], nil), fiber.StatusNotFound, "BOT_EXEMPT_NOT_FOUND")
	if after := card("viewer").raw; !strings.Contains(after, `"bot_exempt":[]`) {
		t.Errorf("card after ending: %s", after)
	}
	var audited int
	if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) FROM agent_audit WHERE project_id = $1
		AND action IN ('waf.bot.visitor_let_in', 'waf.bot.block_updated', 'waf.bot.exempt_ended')`,
		f.project).Scan(&audited); err != nil || audited != 4 {
		t.Errorf("audit entries: %d %v", audited, err)
	}
	// An application write takes the list only in its bounds.
	route := project + "/agents/" + f.agentID + "/routes/" + f.appID
	bad := call(t, f.app, http.MethodPut, route, f.tokens["owner"], map[string]any{"proxy_config": map[string]any{
		"bot_exempt": []any{map[string]any{"network": "0.0.0.0/0", "until": "2030-01-01T00:00:00Z"}}}})
	wantStatus(t, "every address", bad, fiber.StatusBadRequest, "INVALID_PROXY_CONFIG")
	// A new entry is narrow and short, whichever route writes it.
	soon := time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05Z")
	for name, entry := range map[string]map[string]any{
		"wide": {"network": "203.0.0.0/16", "until": soon},
		"long": {"network": "203.0.113.1", "until": "2030-01-01T00:00:00Z"},
	} {
		for _, path := range []string{app, route} {
			r := call(t, f.app, http.MethodPut, path, f.tokens["owner"], map[string]any{"proxy_config": map[string]any{"bot_exempt": []any{entry}}})
			wantStatus(t, name+" "+path, r, fiber.StatusBadRequest, "INVALID_PROXY_CONFIG")
		}
	}
}

// A program nobody has looked at is listed first, so the cut to 100 keeps what the notice is about.
func TestDBBotCardListsNewProgramsFirst(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	refused := func(userAgent string) repository.WAFDecision {
		return repository.WAFDecision{ProjectID: f.project, AgentID: f.agentID, AppID: f.appID, EventTime: time.Now(), Action: "block",
			AnalyzeMethod: "bot", BotScore: 100, UserAgent: userAgent, RemoteAddr: "192.0.2.1"}
	}
	if err := f.repo.WAF.InsertDecisions(ctx, []repository.WAFDecision{refused("quiet")}); err != nil {
		t.Fatal(err)
	}
	later, keys := []repository.WAFDecision{}, []string{}
	for i := range 100 {
		userAgent := fmt.Sprintf("seen/%d", i)
		later = append(later, refused(userAgent))
		keys = append(keys, domain.BotProgramKey(userAgent, "192.0.2.1", ""))
	}
	if err := f.repo.WAF.InsertDecisions(ctx, later); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.WAF.MarkBotProgramsSeen(ctx, f.project, f.appID, keys); err != nil {
		t.Fatal(err)
	}
	r := call(t, f.app, http.MethodGet, "/api/projects/"+f.project+"/apps/"+f.appID+"/bots", f.tokens["viewer"], nil)
	wantStatus(t, "card", r, fiber.StatusOK, "")
	programs, _ := r.body["programs"].([]any)
	if len(programs) != 100 {
		t.Fatalf("%d programs", len(programs))
	}
	if first, _ := programs[0].(map[string]any); first["user_agent"] != "quiet" || first["new"] != true {
		t.Errorf("first program %v", first)
	}
}

// The good bots route: the ready list with the age of its addresses, and when each good bot was last seen.
func TestDBGoodBotsRoute(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	fetched := time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
	if _, err := f.repo.DB.Exec(ctx, `INSERT INTO good_bot_ranges (list_id, fetched_at, checked_at) VALUES ('bing', $1, $1)
		ON CONFLICT (list_id) DO UPDATE SET fetched_at = $1`, fetched); err != nil {
		t.Fatal(err)
	}
	// A failed first fetch leaves a row without a time.
	if _, err := f.repo.DB.Exec(ctx, `INSERT INTO good_bot_ranges (list_id, fetched_at, checked_at) VALUES ('google', NULL, NOW())
		ON CONFLICT (list_id) DO UPDATE SET fetched_at = NULL`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.repo.DB.Exec(context.Background(), `DELETE FROM good_bot_ranges WHERE list_id IN ('bing', 'google')`)
	})
	seen := func(app, name string, ago time.Duration) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, `INSERT INTO waf_decisions (agent_id, app_id, action, good_bot, event_time, recorded_at)
			VALUES ($1, NULLIF($2, '')::uuid, 'allow', $3, $4, $4)`, f.agentID, app, name, time.Now().Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	seen(f.appID, "Monitor", 48*time.Hour)
	seen(f.appID, "Monitor", time.Hour)
	seen(f.appID, "Gone", 31*24*time.Hour)
	seen("", "Elsewhere", time.Hour)

	get := func(path, as string) (map[string]any, testResponse) {
		t.Helper()
		r := call(t, f.app, http.MethodGet, "/api/projects/"+path, f.tokens[as], nil)
		wantStatus(t, path, r, fiber.StatusOK, "")
		last, _ := r.body["last_seen"].(map[string]any)
		return last, r
	}
	last, project := get(f.project+"/waf/good-bots", "viewer")
	if len(last) != 2 || last["Monitor"] == nil || last["Elsewhere"] == nil {
		t.Errorf("project: %v", last)
	}
	if at, err := time.Parse(time.RFC3339, fmt.Sprint(last["Monitor"])); err != nil || time.Since(at) > 2*time.Hour {
		t.Errorf("the newest is not the one given: %v", last["Monitor"])
	}
	if last, _ := get(f.project+"/apps/"+f.appID+"/waf/good-bots", "viewer"); len(last) != 1 || last["Monitor"] == nil {
		t.Errorf("app: %v", last)
	}
	if last, _ := get(f.other+"/waf/good-bots", "memberB"); len(last) != 0 {
		t.Errorf("another project: %v", last)
	}
	wantStatus(t, "foreign app", call(t, f.app, http.MethodGet, "/api/projects/"+f.other+"/apps/"+f.appID+"/waf/good-bots",
		f.tokens["memberB"], nil), fiber.StatusNotFound, "")
	ages := map[string]any{}
	list, _ := project.body["catalog"].([]any)
	for _, item := range list {
		entry, _ := item.(map[string]any)
		ages[fmt.Sprint(entry["id"])] = entry["list_fetched_at"]
	}
	bing, err := time.Parse(time.RFC3339, fmt.Sprint(ages["bing"]))
	if err != nil || !bing.Equal(fetched) || ages["google"] != nil || len(ages) != len(engine.GoodBotCatalog()) {
		t.Errorf("catalog: %v", ages)
	}
}

// The hash of a secret header, which somebody who may only read does not see.
func TestDBGoodBotHeaderHashReads(t *testing.T) {
	f := newMaintenanceFixture(t)
	config := "/api/projects/" + f.project + "/config"
	revision := call(t, f.app, http.MethodGet, config, f.tokens["owner"], nil).body["config_revision"]
	if revision == nil {
		revision = 0
	}
	hash := strings.ReplaceAll(uuid.NewString()+uuid.NewString(), "-", "")
	entry := map[string]any{"id": "monitor", "name": "Monitor", "skip": []string{"score"},
		"header": map[string]any{"name": "X-Bot-Token", "sha256": hash}}
	saved := call(t, f.app, http.MethodPut, config, f.tokens["owner"], map[string]any{"expected_revision": revision,
		"rules_json": map[string]any{"bot_protection": map[string]any{"good_bots": []any{entry}}}})
	wantStatus(t, "save", saved, fiber.StatusOK, "")
	for as, shown := range map[string]bool{"owner": true, "memberA": true, "viewer": false} {
		r := call(t, f.app, http.MethodGet, config, f.tokens[as], nil)
		wantStatus(t, as, r, fiber.StatusOK, "")
		if strings.Contains(r.raw, hash) != shown || !strings.Contains(r.raw, "X-Bot-Token") {
			t.Errorf("%s reads %s", as, r.raw)
		}
	}
}

func TestDBBotSwitchAddsSearchEngines(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	bots := "/api/projects/" + f.project + "/apps/" + f.appID + "/bots"
	put := func(body map[string]any) testResponse {
		t.Helper()
		return call(t, f.app, http.MethodPut, bots, f.tokens["memberA"], body)
	}
	missing := func() string {
		t.Helper()
		r := call(t, f.app, http.MethodGet, bots, f.tokens["viewer"], nil)
		wantStatus(t, "card", r, fiber.StatusOK, "")
		list, err := json.Marshal(r.body["search_engines_missing"])
		if err != nil {
			t.Fatal(err)
		}
		return string(list)
	}
	audits := func(action string) (n int, metadata string) {
		t.Helper()
		// The number of entries and the latest one.
		if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) OVER (), COALESCE(metadata::text, '') FROM agent_audit
			WHERE project_id = $1 AND action = $2 ORDER BY created_at DESC LIMIT 1`, f.project, action).Scan(&n, &metadata); err != nil {
			t.Fatal(err)
		}
		return n, metadata
	}
	const all = `["google","bing","apple","duckduckgo"]`
	if got := missing(); got != all {
		t.Fatalf("missing %s", got)
	}
	// Without the key the policy is left alone, and so it is where the score only records or does not refuse.
	for _, body := range []map[string]any{{"block": true}, {"block": false, "add_search_engines": true}, {"block": nil, "add_search_engines": true}} {
		wantStatus(t, "switch", put(body), fiber.StatusOK, "")
	}
	if got := missing(); got != all {
		t.Errorf("missing %s after switches that add nothing", got)
	}
	wantStatus(t, "not a boolean", put(map[string]any{"block": true, "add_search_engines": "yes"}), fiber.StatusBadRequest, "BOT_BLOCK_INVALID")
	wantStatus(t, "false", put(map[string]any{"block": true, "add_search_engines": false}), fiber.StatusOK, "")

	// Config tabs opened before the engines are added: of the project, and of the app that takes its policy.
	appConfig := "/api/projects/" + f.project + "/agents/" + f.agentID + "/routes/" + f.appID + "/config"
	var projectRevision, appRevision int64
	revisions := func() {
		t.Helper()
		if err := f.repo.DB.QueryRow(ctx, `SELECT p.waf_config_revision, a.waf_config_revision FROM apps a JOIN projects p ON p.id = a.project_id
			WHERE a.id = $1`, f.appID).Scan(&projectRevision, &appRevision); err != nil {
			t.Fatal(err)
		}
	}
	saveStale := func() {
		t.Helper()
		for _, path := range []string{"/api/projects/" + f.project + "/config", appConfig} {
			revision := projectRevision
			if path == appConfig {
				revision = appRevision
			}
			body := map[string]any{"expected_revision": revision, "rules_json": json.RawMessage(engine.DefaultRulesJSON())}
			wantStatus(t, "stale "+path, call(t, f.app, http.MethodPut, path, f.tokens["memberA"], body), fiber.StatusConflict, "CONFIG_CONFLICT")
		}
	}
	revisions()

	wantStatus(t, "add", put(map[string]any{"block": true, "add_search_engines": true}), fiber.StatusOK, "")
	saveStale()
	if got := missing(); got != `[]` {
		t.Errorf("missing %s after adding", got)
	}
	if n, _ := audits("waf.config_saved"); n != 1 {
		t.Errorf("%d entries for the save of the policy", n)
	}
	if _, metadata := audits("waf.bot.block_updated"); !strings.Contains(metadata, "duckduckgo") {
		t.Errorf("audit %s", metadata)
	}
	if got := missing(); got != `[]` {
		t.Errorf("missing %s after the refused saves", got)
	}
	// An app with rules of its own: its own revision moves.
	if _, err := f.repo.DB.Exec(ctx, `INSERT INTO app_configs (app_id, rules_json) VALUES ($1, '{"geo":{}}')`, f.appID); err != nil {
		t.Fatal(err)
	}
	revisions()
	wantStatus(t, "add to own rules", put(map[string]any{"block": true, "add_search_engines": true}), fiber.StatusOK, "")
	body := map[string]any{"expected_revision": appRevision, "rules_json": json.RawMessage(engine.DefaultRulesJSON())}
	wantStatus(t, "stale own", call(t, f.app, http.MethodPut, appConfig, f.tokens["memberA"], body), fiber.StatusConflict, "CONFIG_CONFLICT")
}
