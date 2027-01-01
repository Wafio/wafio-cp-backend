package httpadapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// bundleFixture is a tlsFixture whose agent also serves "filler", an application whose stored policy
// sets how close to the limit the bundle is.
type bundleFixture struct {
	*tlsFixture
	filler string
}

func newBundleFixture(t *testing.T) *bundleFixture {
	t.Helper()
	b := &bundleFixture{tlsFixture: newTLSFixture(t)}
	b.filler = b.route(t, "filler", 19600)
	return b
}

func (b *bundleFixture) route(t *testing.T, name string, port int) string {
	t.Helper()
	r := call(t, b.app, http.MethodPost, "/api/projects/"+b.project+"/agents/"+b.agentID+"/routes", b.tokens["owner"],
		map[string]any{"name": name + "-" + b.name, "listen_host": "0.0.0.0", "listen_port": port, "upstream": "http://10.0.0.7:3000"})
	wantStatus(t, "create route "+name, r, fiber.StatusCreated, "")
	route, _ := r.body["route"].(map[string]any)
	id, _ := route["app_id"].(string)
	return id
}

func (b *bundleFixture) size(t *testing.T) int {
	t.Helper()
	n, err := b.srv.BundleBytes(context.Background(), b.project, b.agentID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// fill makes the bundle of the agent room bytes smaller than the limit, or larger when room is negative.
func (b *bundleFixture) fill(t *testing.T, room int) {
	t.Helper()
	pad := func(n int) {
		b.exec(t, `INSERT INTO app_configs (app_id, rules_json, sensitivity, generation) VALUES ($1, $2::jsonb, 2, 1)
			ON CONFLICT (app_id) DO UPDATE SET rules_json = EXCLUDED.rules_json`, b.filler, `{"pad":"`+strings.Repeat("x", n)+`"}`)
	}
	pad(1)
	small := b.size(t)
	pad(1 + engine.MaxAgentBundleBytes - room - small)
	if got := b.size(t); got != engine.MaxAgentBundleBytes-room {
		t.Fatalf("padded bundle is %d bytes, want %d", got, engine.MaxAgentBundleBytes-room)
	}
}

func longRule(name string, enabled bool, n int) map[string]any {
	return map[string]any{"name": name, "mode": "gui", "action": "block", "enabled": enabled, "condition_logic": "and",
		"conditions": []any{map[string]any{"field": "path", "operator": "contains", "value": "/" + strings.Repeat("v", n)}}}
}

// Every change that makes the bundle of an agent larger than it accepts is refused with 409 and stores
// nothing.
func TestDBBundleLimitRefusesEveryGrowth(t *testing.T) {
	b := newBundleFixture(t)
	owner := b.tokens["owner"]
	project := "/api/projects/" + b.project
	app := project + "/apps/" + b.appID
	rules := app + "/custom-rules"
	config := project + "/agents/" + b.agentID + "/routes/" + b.appID + "/config"
	do := func(method, target string, body any) testResponse { return b.do(t, method, target, "owner", body) }
	ruleID := func(body map[string]any) string {
		r := do(http.MethodPost, rules, body)
		wantStatus(t, "create rule", r, fiber.StatusCreated, "")
		id, _ := r.body["id"].(string)
		return id
	}

	disabled := ruleID(longRule("off", false, 500))
	short := ruleID(longRule("short", true, 1))
	// A history entry larger than what is in force, so that restoring it grows the bundle.
	b.exec(t, `INSERT INTO waf_project_config_history (project_id, revision, rules_json, sensitivity) VALUES ($1, 1000, $2::jsonb, 2)`,
		b.project, string(engine.NewProjectRulesJSON()))
	b.exec(t, `INSERT INTO waf_app_config_history (app_id, project_id, revision, rules_json, sensitivity) VALUES ($1, $2, 1000, $3::jsonb, 2)`,
		b.appID, b.project, string(engine.NewProjectRulesJSON()))
	revision := func(target string) any {
		if v := call(t, b.app, http.MethodGet, target, owner, nil).body["config_revision"]; v != nil {
			return v
		}
		return 0
	}
	projectRevision, appRevision := revision(project+"/config"), revision(config)

	var decision float64
	var recorded time.Time
	if err := b.repo.DB.QueryRow(context.Background(), `INSERT INTO waf_decisions (agent_id, app_id, remote_addr, action, event_time, recorded_at)
		VALUES ($1, $2, '203.0.113.9', 'block', NOW(), NOW()) RETURNING id, recorded_at`, b.agentID, b.appID).Scan(&decision, &recorded); err != nil {
		t.Fatal(err)
	}

	otherAgent, moving := createTestRoute(t, b.dbFixture, "moving-"+b.name, 19601, nil)
	wantStatus(t, "rule of the moving app", do(http.MethodPost, project+"/apps/"+moving+"/custom-rules", longRule("big", true, 500)), fiber.StatusCreated, "")
	gw := b.route(t, "gw", 19602)
	b.bind(t, b.agentID)
	wantStatus(t, "gateway app", do(http.MethodPut, project+"/apps/"+gw+"/tls", gateway("acme", "shop.example.com")), fiber.StatusOK, "")
	cert := b.newCert(t, certOpts{names: []string{"shop.example.com"}})

	b.fill(t, 0)
	size, gen := b.size(t), b.generation(t, b.agentID)

	longUpstream := "http://" + strings.Repeat("u", 60) + ".example.com:3000"
	ways := []struct {
		name, method, target string
		body                 any
		code                 string
	}{
		{"custom rule, GUI", http.MethodPost, rules, longRule("new", true, 500), ""},
		{"custom rule, script", http.MethodPost, rules, map[string]any{"name": "s", "mode": "script", "action": "block", "script": strings.Repeat("waf_block()\n", 40)}, ""},
		{"custom rule, tuning", http.MethodPost, rules, tuningRuleBody("t", true, map[string]any{
			"scope":  map[string]any{"logic": "and", "conditions": []any{map[string]any{"field": "path", "operator": "contains", "value": strings.Repeat("v", 500)}}},
			"effect": map[string]any{"action": "log"}}), ""},
		{"custom rule update", http.MethodPut, rules + "/" + short, longRule("short", true, 500), ""},
		{"custom rule enable", http.MethodPut, rules + "/" + disabled, map[string]any{"enabled": true}, ""},
		{"project policy", http.MethodPut, project + "/config", map[string]any{"expected_revision": projectRevision, "rules_json": map[string]any{"path_exceptions": []any{map[string]any{"path": "/" + strings.Repeat("p", 400)}}}}, ""},
		{"project policy restore", http.MethodPost, project + "/config-history/1000/rollback", map[string]any{"expected_revision": projectRevision}, ""},
		{"application policy", http.MethodPut, config, map[string]any{"expected_revision": appRevision, "rules_json": map[string]any{"path_exceptions": []any{map[string]any{"path": "/" + strings.Repeat("p", 400)}}}}, ""},
		{"application policy restore", http.MethodPost, app + "/waf/config-history/1000/rollback", map[string]any{"expected_revision": appRevision}, ""},
		{"bots: record only", http.MethodPut, app + "/bots", map[string]any{"block": false}, ""},
		{"bots: block with search engines", http.MethodPut, app + "/bots", map[string]any{"block": true, "add_search_engines": true}, ""},
		{"bots: let a visitor in", http.MethodPost, fmt.Sprintf("%s/waf/decisions/%.0f/let-in?recorded_at=%s", app, decision, url.QueryEscape(recorded.UTC().Format(time.RFC3339Nano))), nil, ""},
		{"move an application to the agent", http.MethodPut, project + "/apps/" + moving + "/waf-agent", map[string]any{"agent_id": b.agentID, "mode": "block"}, ""},
		{"new route", http.MethodPost, project + "/agents/" + b.agentID + "/routes", map[string]any{"name": "one-more-" + b.name, "listen_port": 19603, "upstream": "http://10.0.0.7:3000"}, ""},
		{"route update", http.MethodPut, project + "/agents/" + b.agentID + "/routes/" + b.appID, map[string]any{"upstream": longUpstream}, ""},
		{"application update", http.MethodPut, app, map[string]any{"upstream_url": longUpstream}, ""},
		{"maintenance", http.MethodPut, app + "/maintenance", map[string]any{"enabled": true, "message": "back soon"}, "MAINTENANCE_BUNDLE_TOO_LARGE"},
		{"compression", http.MethodPut, app + "/delivery/compression", map[string]any{"enabled": true}, ""},
		{"static files", http.MethodPut, app + "/delivery/static-files", map[string]any{"enabled": true, "root": "/var/www/shop/public"}, ""},
		{"cache", http.MethodPut, app + "/delivery/cache", map[string]any{"enabled": true}, ""},
		{"TLS settings", http.MethodPut, app + "/tls", gateway("acme", "other.example.com"), "TLS_BUNDLE_TOO_LARGE"},
		{"connection limit", http.MethodPut, project + "/agents/" + b.agentID + "/connection-limit", map[string]any{"max_connections": 12000}, ""},
		{"certificate upload", http.MethodPost, project + "/apps/" + gw + "/tls/certificate", map[string]any{"chain_pem": cert.chain, "key_pem": cert.key}, ""},
	}
	for _, way := range ways {
		t.Run(way.name, func(t *testing.T) {
			code := way.code
			if code == "" {
				code = "BUNDLE_TOO_LARGE"
			}
			r := b.do(t, way.method, way.target, "owner", way.body)
			wantStatus(t, way.name, r, fiber.StatusConflict, code)
			if text, _ := r.body["error"].(string); !strings.Contains(text, "4,193,280 bytes") || !strings.Contains(text, b.agentName) {
				t.Errorf("answer %s", r.raw)
			}
			if got := b.size(t); got != size || b.generation(t, b.agentID) != gen {
				t.Errorf("a refused change was stored: %d bytes, was %d", got, size)
			}
		})
	}
	if agent, _, err := b.repo.WAF.GetAssignment(context.Background(), b.project, moving); err != nil || agent != otherAgent {
		t.Errorf("the refused move changed the assignment: %s %v", agent, err)
	}
}

// While a bundle is over the limit, every change that adds nothing is saved and says that the bundle
// is still too large, a change that adds something is refused, and the agent is shown as over.
func TestDBBundleLimitShrinkingPassesWhileOver(t *testing.T) {
	b := newBundleFixture(t)
	project := "/api/projects/" + b.project
	app := project + "/apps/" + b.appID
	rules := app + "/custom-rules"
	do := func(method, target string, body any) testResponse { return b.do(t, method, target, "owner", body) }
	ok := func(what string, r testResponse, status int, warned bool) {
		t.Helper()
		wantStatus(t, what, r, status, "")
		text, _ := r.body["bundle_warning"].(string)
		if warned != (text != "") || (warned && !strings.Contains(text, b.agentName)) {
			t.Errorf("%s: bundle_warning %q in %s", what, text, r.raw)
		}
	}

	r := do(http.MethodPost, rules, longRule("long", true, 500))
	ok("create while small", r, fiber.StatusCreated, false)
	id, _ := r.body["id"].(string)
	page := func(n int) map[string]any {
		return map[string]any{"enabled": true, "custom_html": "<p>" + strings.Repeat("m", n) + "</p>"}
	}
	ok("maintenance while small", do(http.MethodPut, app+"/maintenance", page(2000)), fiber.StatusOK, false)
	cache := func(cookies ...string) map[string]any {
		return map[string]any{"enabled": true, "session_cookies": cookies}
	}
	ok("cache while small", do(http.MethodPut, app+"/delivery/cache", cache("first_session_cookie", "second_session_cookie")), fiber.StatusOK, false)
	gw := project + "/apps/" + b.route(t, "gw", 19602) + "/tls"
	ok("TLS while small", do(http.MethodPut, gw, gateway("acme", longHosts(3)...)), fiber.StatusOK, false)
	quiet, _ := createTestRoute(t, b.dbFixture, "quiet-"+b.name, 19604, nil)

	b.fill(t, -5000)

	// An answer waits for one size only; the others are there a moment later.
	var seen map[string]any
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		list := call(t, b.app, http.MethodGet, "/api/fleet/agents?kind=waf&project="+b.project, b.tokens["owner"], nil)
		wantStatus(t, "list", list, fiber.StatusOK, "")
		agents, _ := list.body["agents"].([]any)
		seen = map[string]any{}
		for _, a := range agents {
			m, _ := a.(map[string]any)
			seen[fmt.Sprint(m["id"])] = m["bundle_over_limit"]
		}
		if seen[b.agentID] != nil || time.Now().After(deadline) {
			break
		}
	}
	over, _ := seen[b.agentID].(map[string]any)
	if size, _ := over["size"].(float64); int(size) <= engine.MaxAgentBundleBytes || over["limit"] != float64(engine.MaxAgentBundleBytes) || len(seen) != 2 || seen[quiet] != nil {
		t.Errorf("bundle_over_limit of the list: %v", seen)
	}
	one := call(t, b.app, http.MethodGet, "/api/fleet/agents/"+b.agentID, b.tokens["owner"], nil)
	if one.body["bundle_over_limit"] == nil {
		t.Errorf("the agent does not say it is over: %s", one.raw)
	}

	wantStatus(t, "growth is refused", do(http.MethodPost, rules, longRule("more", true, 10)), fiber.StatusConflict, "BUNDLE_TOO_LARGE")
	ok("same size", do(http.MethodPut, rules+"/"+id, longRule("lung", true, 500)), fiber.StatusOK, true)
	ok("shorter rule", do(http.MethodPut, rules+"/"+id, longRule("long", true, 100)), fiber.StatusOK, true)
	ok("rule off", do(http.MethodPut, rules+"/"+id, map[string]any{"enabled": false}), fiber.StatusOK, true)
	ok("rule deleted", do(http.MethodDelete, rules+"/"+id, nil), fiber.StatusOK, true)
	ok("shorter page", do(http.MethodPut, app+"/maintenance", page(1000)), fiber.StatusOK, true)
	wantStatus(t, "longer page", do(http.MethodPut, app+"/maintenance", page(3000)), fiber.StatusConflict, "MAINTENANCE_BUNDLE_TOO_LARGE")
	ok("shorter cookie list", do(http.MethodPut, app+"/delivery/cache", cache("first_session_cookie")), fiber.StatusOK, true)
	wantStatus(t, "longer cookie list", do(http.MethodPut, app+"/delivery/cache", cache("first_session_cookie", "second_session_cookie", "third")), fiber.StatusConflict, "BUNDLE_TOO_LARGE")
	ok("fewer hosts", do(http.MethodPut, gw, gateway("acme", longHosts(2)...)), fiber.StatusOK, true)
	wantStatus(t, "more hosts", do(http.MethodPut, gw, gateway("acme", longHosts(4)...)), fiber.StatusConflict, "TLS_BUNDLE_TOO_LARGE")
	ok("maintenance off", do(http.MethodPut, app+"/maintenance", map[string]any{"enabled": false}), fiber.StatusOK, true)

	// Removing the application that fills the bundle brings it under the limit.
	ok("delete the large application", do(http.MethodDelete, project+"/apps/"+b.filler, nil), fiber.StatusOK, false)
}

// Two changes that each fit, saved at the same time through two control planes on one database, do not
// both pass.
func TestDBBundleLimitTwoSavesAtOnce(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	second := f.addRoute(t, f.agentID, "second-"+f.agentName, 19700)
	other, err := repository.New(ctx, os.Getenv("TEST_DB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)

	// The measure of each control plane reads through its own repository. padding stands for the rest of
	// a large bundle, so that the rounds do not build 4 MiB each time.
	padding := 0
	measure := func(repo *repository.Repository) func(context.Context, string, string) (int, error) {
		sizer, ok := agentserver.NewProjectBundleLoaderWithGoodBot(repo, nil).(handlers.BundleSizer)
		if !ok {
			t.Fatal("the bundle loader cannot measure")
		}
		return func(ctx context.Context, project, agent string) (int, error) {
			n, err := sizer.BundleBytes(ctx, project, agent, nil)
			return n + padding, err
		}
	}
	planes := []*repository.Repository{f.repo, other}
	for _, repo := range planes {
		repo.MeasureBundlesWith(measure(repo))
	}
	apps := []string{f.appID, second}
	rule := domain.CustomRule{Name: "r", Mode: "gui", Action: "block", Enabled: true, ConditionLogic: "and",
		Conditions: []domain.CustomRuleCondition{{Field: "path", Operator: "contains", Value: strings.Repeat("v", 500)}}}
	size := func() int {
		n, err := measure(f.repo)(ctx, f.project, f.agentID)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	empty := size()
	first, err := f.repo.WafCustomRules.Create(ctx, f.appID, rule)
	if err != nil {
		t.Fatal(err)
	}
	one := size() - empty
	if _, err := f.repo.WafCustomRules.Delete(ctx, f.appID, first.ID); err != nil {
		t.Fatal(err)
	}
	padding = engine.MaxAgentBundleBytes - empty - one - one/2 // room for one rule, not for two

	const rounds = 200
	over, notOne := 0, 0
	for range rounds {
		var wg sync.WaitGroup
		var ids [2]string
		var errs [2]error
		start := make(chan struct{})
		for i, repo := range planes {
			wg.Go(func() {
				<-start
				created, err := repo.WafCustomRules.Create(ctx, apps[i], rule)
				if errs[i] = err; err == nil {
					ids[i] = created.ID
				}
			})
		}
		close(start)
		wg.Wait()
		if size() > engine.MaxAgentBundleBytes {
			over++
		}
		stored := 0
		for i := range planes {
			switch {
			case errs[i] == nil:
				stored++
				if _, err := f.repo.WafCustomRules.Delete(ctx, apps[i], ids[i]); err != nil {
					t.Fatal(err)
				}
			case !errors.Is(errs[i], repository.ErrBundleTooLarge):
				t.Fatal(errs[i])
			}
		}
		if stored != 1 {
			notOne++
		}
	}
	if over != 0 || notOne != 0 {
		t.Errorf("of %d rounds: %d ended over the limit, %d did not store exactly one rule", rounds, over, notOne)
	}
}

// holdProject takes, from outside, the lock that the saves of the project wait for.
func (b *bundleFixture) holdProject(t *testing.T) (release func()) {
	t.Helper()
	conn, err := b.repo.DB.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(context.Background(), `SELECT pg_advisory_lock(hashtextextended($1, 0))`, "waf-project-bundle:"+b.project); err != nil {
		t.Fatal(err)
	}
	release = sync.OnceFunc(func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock_all()`)
		conn.Release()
	})
	t.Cleanup(release) // a test that stops early must not leave the others waiting
	return release
}

func TestDBBundleLimitRemovalsDoNotDependOnMeasuring(t *testing.T) {
	b := newBundleFixture(t)
	project := "/api/projects/" + b.project
	app := project + "/apps/" + b.appID
	rules := app + "/custom-rules"
	do := func(method, target string, body any) testResponse { return b.do(t, method, target, "owner", body) }
	ruleID := func(name string) string {
		r := do(http.MethodPost, rules, longRule(name, true, 10))
		wantStatus(t, "create rule", r, fiber.StatusCreated, "")
		id, _ := r.body["id"].(string)
		return id
	}
	first, second, third := ruleID("first"), ruleID("second"), ruleID("third")
	moved, gone := b.route(t, "moved", 19610), b.route(t, "gone", 19611)
	b.exec(t, `UPDATE apps SET proxy_config = jsonb_build_object('bot_exempt', jsonb_build_array(jsonb_build_object('network', '203.0.113.9/32', 'until', '2099-01-01T00:00:00Z'))) WHERE id = $1`, b.appID)
	removed := func(what string, r testResponse) {
		t.Helper()
		if r.status != fiber.StatusOK && r.status != fiber.StatusNoContent {
			t.Errorf("%s: %d %s", what, r.status, r.raw)
		}
	}

	release := b.holdProject(t)
	start := time.Now()
	removed("delete a rule while the project is held", do(http.MethodDelete, rules+"/"+third, nil))
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the removal waited %s for the other changes of the project", took)
	}
	release()

	b.repo.MeasureBundlesWith(func(context.Context, string, string) (int, error) { return 0, errors.New("cannot build") })
	removed("disable a rule", do(http.MethodPut, rules+"/"+first, map[string]any{"enabled": false}))
	removed("delete a rule", do(http.MethodDelete, rules+"/"+second, nil))
	removed("end an exemption", do(http.MethodDelete, app+"/bots/exempt?network="+url.QueryEscape("203.0.113.9/32"), nil))
	removed("unassign an application", do(http.MethodDelete, project+"/apps/"+moved+"/waf-agent", nil))
	removed("delete an application", do(http.MethodDelete, project+"/apps/"+gone, nil))
	var left int
	if err := b.repo.DB.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM waf_custom_rules WHERE app_id = $1 AND enabled)
		+ (SELECT count(*) FROM apps WHERE id = $2) + (SELECT count(*) FROM waf_agent_apps WHERE app_id = $3 AND enabled)`,
		b.appID, gone, moved).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d of what was removed is still there (%v)", left, err)
	}
}

func TestDBBundleLimitSaveSaysToTryAgainWhileTheProjectIsBusy(t *testing.T) {
	b := newBundleFixture(t)
	b.holdProject(t)
	r := b.do(t, http.MethodPost, "/api/projects/"+b.project+"/apps/"+b.appID+"/custom-rules", "owner", longRule("waits", true, 10))
	wantStatus(t, "save while the project is held", r, fiber.StatusServiceUnavailable, "BUNDLE_BUSY")
}
