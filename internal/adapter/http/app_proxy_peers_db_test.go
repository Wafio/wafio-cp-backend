package httpadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// storedProxyConfig is the proxy_config of an application as it is stored.
func storedProxyConfig(t *testing.T, f *dbFixture, appID string) map[string]any {
	t.Helper()
	var raw []byte
	if err := f.repo.DB.QueryRow(context.Background(), `SELECT proxy_config FROM apps WHERE id = $1`, appID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("stored %s: %v", raw, err)
	}
	return doc
}

// A new application does not take fingerprint headers from any client, checks the addresses of search
// engines, keeps detection details off its block page and refuses bots. A write that does not name a key keeps what is
// stored, on a new application and on one stored before the keys existed.
func TestDBNewAppClientChecks(t *testing.T) {
	// The value a new application is created with, by key.
	for key, fresh := range map[string]bool{"fingerprint_headers_any_peer": false, "verify_crawler_addresses": true, "block_details": false, "bot_block": true} {
		t.Run(key, func(t *testing.T) {
			f := newMaintenanceFixture(t)
			route := "/api/projects/" + f.project + "/agents/" + f.agentID + "/routes/" + f.appID
			write := func(proxyConfig map[string]any) any {
				t.Helper()
				r := call(t, f.app, http.MethodPut, route, f.tokens["owner"], map[string]any{"proxy_config": proxyConfig})
				wantStatus(t, "update route", r, fiber.StatusOK, "")
				return storedProxyConfig(t, f.dbFixture, f.appID)[key]
			}

			if got := storedProxyConfig(t, f.dbFixture, f.appID)[key]; got != fresh {
				t.Fatalf("a new app stores %v", got)
			}
			// A route created with a proxy_config that does not name the key.
			withConfig := call(t, f.app, http.MethodPost, "/api/projects/"+f.project+"/agents/"+f.agentID+"/routes", f.tokens["owner"],
				map[string]any{"name": "cfg-" + uuid.NewString()[:8], "listen_host": "0.0.0.0", "listen_port": 18091,
					"upstream": "http://10.0.0.7:3000", "proxy_config": map[string]any{"max_conns": 5}})
			wantStatus(t, "create route", withConfig, fiber.StatusCreated, "")
			created, _ := withConfig.body["route"].(map[string]any)
			id, _ := created["app_id"].(string)
			if got := storedProxyConfig(t, f.dbFixture, id); got[key] != fresh || got["max_conns"] != 5.0 {
				t.Errorf("a new app with a proxy_config stores %v", got)
			}

			if got := write(map[string]any{"max_conns": 1}); got != fresh {
				t.Errorf("a write without the key stored %v", got)
			}
			for _, on := range []bool{!fresh, fresh} {
				if got := write(map[string]any{key: on}); got != on {
					t.Errorf("setting %t stored %v", on, got)
				}
			}
			// An app stored before the key has none, and a write does not give it one.
			if _, err := f.repo.DB.Exec(context.Background(), `UPDATE apps SET proxy_config = '{}' WHERE id = $1`, f.appID); err != nil {
				t.Fatal(err)
			}
			if got := write(map[string]any{"max_conns": 2}); got != nil {
				t.Errorf("a stored app got %v", got)
			}
		})
	}
}

// Both ways of creating an application answer with the client checks that were stored.
func TestDBNewAppAnswersWithItsClientChecks(t *testing.T) {
	f := newMaintenanceFixture(t)
	apps := "/api/projects/" + f.project + "/apps"
	routes := "/api/projects/" + f.project + "/agents/" + f.agentID + "/routes"
	route := func(port int, extra map[string]any) map[string]any {
		body := map[string]any{"name": "new-" + uuid.NewString()[:8], "listen_host": "0.0.0.0",
			"listen_port": port, "upstream": "http://10.0.0.7:3000"}
		maps.Copy(body, extra)
		return body
	}
	for _, tc := range []struct {
		what, path, field string
		body              map[string]any
	}{
		{"an application", apps, "app", map[string]any{"name": "new-" + uuid.NewString()[:8]}},
		{"a route", routes, "route", route(18092, nil)},
		{"a route with a proxy_config", routes, "route", route(18093, map[string]any{"proxy_config": map[string]any{"max_conns": 5}})},
	} {
		r := call(t, f.app, http.MethodPost, tc.path, f.tokens["owner"], tc.body)
		wantStatus(t, tc.what, r, fiber.StatusCreated, "")
		created, _ := r.body[tc.field].(map[string]any)
		got, _ := created["proxy_config"].(map[string]any)
		if got["fingerprint_headers_any_peer"] != false || got["verify_crawler_addresses"] != true {
			t.Errorf("%s: answered proxy_config %v", tc.what, created["proxy_config"])
		}
	}
}

// An agent of v2.3.0 reports neither feature, and the agent of an application says so.
func TestDBOldAgentTakesNoClientCheck(t *testing.T) {
	f := newMaintenanceFixture(t)
	path := "/api/projects/" + f.project + "/apps/" + f.appID + "/waf-agent"
	for _, tc := range []struct {
		name     string
		features []string
		want     bool
	}{
		{"v2.3.0", []string{engine.FeatureScriptRules, engine.FeatureMaintenanceMode, engine.FeatureEdgeCache}, false},
		{"this release", []string{engine.FeatureFingerprintHeaders, engine.FeatureCrawlerAddresses}, true},
	} {
		got := engine.AgentEdgeFeatures(tc.features)
		if err := f.repo.Edge.UpdateEdgeFeatures(context.Background(), f.project, f.agentID, got.Redirects, got.Compression,
			got.StaticFiles, got.Cache, got.PathUpstreams, got.BodySpool, got.FingerprintHeaders, got.CrawlerAddresses, got.BotScore, got.PolicyChoices); err != nil {
			t.Fatal(err)
		}
		r := call(t, f.app, http.MethodGet, path, f.tokens["viewer"], nil)
		wantStatus(t, tc.name, r, fiber.StatusOK, "")
		for _, field := range []string{"fingerprint_headers", "crawler_addresses"} {
			if r.body[field] != tc.want {
				t.Errorf("%s: %s is %v", tc.name, field, r.body[field])
			}
		}
	}
}

// Behind a proxy on a local address that is not trusted nobody is challenged. The application says so once
// its agent has reported such a request.
func TestDBChallengeSkippedBehindProxyWarning(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	decided := func(peer, headers string) {
		t.Helper()
		exec(`DELETE FROM waf_decisions WHERE app_id = $1`, f.appID)
		exec(`INSERT INTO waf_decisions (agent_id, app_id, remote_addr, action, event_time, recorded_at, request_headers)
			VALUES ($1, $2, $3, 'allow', NOW(), NOW(), $4::jsonb)`, f.agentID, f.appID, peer, headers)
	}
	challenge := func(rules string) {
		t.Helper()
		exec(`INSERT INTO project_configs (project_id, rules_json) VALUES ($1, $2::jsonb)
			ON CONFLICT (project_id) DO UPDATE SET rules_json = EXCLUDED.rules_json`, f.project, rules)
	}
	codes := func(warnings any) []string {
		var out []string
		list, _ := warnings.([]any)
		for _, w := range list {
			m, _ := w.(map[string]any)
			code, _ := m["code"].(string)
			out = append(out, code)
		}
		return out
	}
	code := "CHALLENGE_SKIPPED_BEHIND_PROXY"
	warned := func(what string, want bool) {
		t.Helper()
		base := "/api/projects/" + f.project
		one := call(t, f.app, http.MethodGet, base+"/apps/"+f.appID, f.tokens["owner"], nil)
		wantStatus(t, what, one, fiber.StatusOK, "")
		app, _ := one.body["app"].(map[string]any)
		list := call(t, f.app, http.MethodGet, base+"/apps", f.tokens["viewer"], nil)
		apps, _ := list.body["apps"].([]any)
		routes := call(t, f.app, http.MethodGet, base+"/agents/"+f.agentID+"/routes", f.tokens["owner"], nil)
		rows, _ := routes.body["routes"].([]any)
		if len(apps) != 1 || len(rows) != 1 {
			t.Fatalf("%s: apps %s, routes %s", what, list.raw, routes.raw)
		}
		first, _ := apps[0].(map[string]any)
		row, _ := rows[0].(map[string]any)
		for from, got := range map[string]any{"app": app["proxy_warnings"], "apps": first["proxy_warnings"], "routes": row["proxy_warnings"]} {
			if slices.Contains(codes(got), code) != want {
				t.Errorf("%s: %s warns %v, want %t", what, from, codes(got), want)
			}
		}
	}
	const proxied = `{"X-Real-IP":"203.0.113.5","x-forwarded-for":"203.0.113.5"}`
	const on = `{"challenge":{"enabled":true}}`

	challenge(on)
	warned("no traffic", false)
	// nginx on the same host, forwarded headers not trusted, the local exemption left as it is.
	decided("127.0.0.1", proxied)
	warned("nginx on the same host", true)
	decided("10.0.0.2", proxied)
	warned("a proxy on a private address", true)

	decided("127.0.0.1", `{"Accept":"text/html"}`)
	warned("a local client with no forwarded header", false)
	decided("198.51.100.4", proxied)
	warned("a public address", false)
	decided("127.0.0.1", proxied)
	challenge(`{"challenge":{"enabled":false}}`)
	warned("challenge off", false)
	challenge(`{"challenge":{"enabled":true,"allow_local_ips":false}}`)
	warned("local clients not skipped", false)
	challenge(on)
	exec(`INSERT INTO app_configs (app_id, rules_json) VALUES ($1, '{"challenge":{"enabled":false}}')`, f.appID)
	warned("the app turns the challenge off", false)
	exec(`DELETE FROM app_configs WHERE app_id = $1`, f.appID)
	warned("the app follows the project again", true)
	exec(`UPDATE apps SET proxy_config = '{"trust_forwarded":true}' WHERE id = $1`, f.appID)
	warned("forwarded headers trusted", false)

	// Without that exemption the visitors still share the address of the proxy.
	code = "CLIENTS_SHARE_ONE_ADDRESS"
	warned("forwarded headers trusted, one address", false)
	exec(`UPDATE apps SET proxy_config = '{}' WHERE id = $1`, f.appID)
	warned("the challenge warning stands in for it", false)
	challenge(`{}`)
	warned("nginx on the same host, no challenge", true)
	decided("127.0.0.1", `{"Accept":"text/html"}`)
	warned("a local client with no forwarded header, no challenge", false)
	// A public address is a proxy only when many requests and all of them say so.
	decided("198.51.100.4", proxied)
	warned("one request of a public address", false)
	exec(`INSERT INTO waf_decisions (agent_id, app_id, remote_addr, action, event_time, recorded_at, request_headers)
		SELECT $1, $2, '198.51.100.' || n, 'allow', NOW(), NOW(), $3::jsonb FROM generate_series(5, 30) n`, f.agentID, f.appID, proxied)
	warned("a CDN that is not listed", true)
	exec(`INSERT INTO waf_decisions (agent_id, app_id, remote_addr, action, event_time, recorded_at, request_headers)
		VALUES ($1, $2, '203.0.113.9', 'allow', NOW(), NOW(), '{}')`, f.agentID, f.appID)
	warned("a visitor that came without a proxy", false)
}

// An application that checks the address of search engines says when the crawlers of its main host name all
// come from other addresses, as a proxy in front may hide theirs, and how many were challenged for that.
func TestDBCrawlersFromOtherAddressesWarning(t *testing.T) {
	f := newMaintenanceFixture(t)
	ctx := context.Background()
	f.srv.CrawlerCIDRs = func(name string) []string {
		return map[string][]string{"Googlebot": {"66.249.64.0/27"}, "Bingbot": {"157.55.39.0/24"}}[name]
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.repo.DB.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	type request struct {
		peer, agent, host string
		challenged        bool
		hoursAgo          int
	}
	const google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	const ads = "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)"
	insert := func(agentID string, r request) {
		t.Helper()
		action, categories := "allow", "{}"
		if r.challenged {
			action, categories = "challenge", "{BotChallenge,CrawlerAddress}"
		}
		exec(`INSERT INTO waf_decisions (agent_id, app_id, host, remote_addr, user_agent, action, categories, event_time, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7::text[], NOW(), NOW() - make_interval(hours => $8))`,
			agentID, f.appID, r.host, r.peer, r.agent, action, categories, r.hoursAgo)
	}
	reported := func(requests ...request) {
		t.Helper()
		exec(`DELETE FROM waf_decisions WHERE app_id = $1`, f.appID)
		for _, r := range requests {
			insert(f.agentID, r)
		}
	}
	challenge := func(on bool) {
		exec(`INSERT INTO project_configs (project_id, rules_json) VALUES ($1, jsonb_build_object('challenge', jsonb_build_object('enabled', $2::bool)))
			ON CONFLICT (project_id) DO UPDATE SET rules_json = EXCLUDED.rules_json`, f.project, on)
	}
	checked := func(on bool) {
		exec(`UPDATE apps SET proxy_config = jsonb_build_object('verify_crawler_addresses', $2::bool) WHERE id = $1`, f.appID, on)
	}
	// elsewhere is the host name the first warning names, "" for no warning; challenged the count of the
	// second, 0 for no warning.
	warned := func(what, elsewhere string, challenged int) {
		t.Helper()
		base := "/api/projects/" + f.project
		one := call(t, f.app, http.MethodGet, base+"/apps/"+f.appID, f.tokens["owner"], nil)
		wantStatus(t, what, one, fiber.StatusOK, "")
		app, _ := one.body["app"].(map[string]any)
		routes := call(t, f.app, http.MethodGet, base+"/agents/"+f.agentID+"/routes", f.tokens["owner"], nil)
		rows, _ := routes.body["routes"].([]any)
		if len(rows) != 1 {
			t.Fatalf("%s: routes %s", what, routes.raw)
		}
		row, _ := rows[0].(map[string]any)
		for from, got := range map[string]any{"app": app["proxy_warnings"], "routes": row["proxy_warnings"]} {
			text := fmt.Sprint(got)
			has := strings.Contains(text, "CRAWLERS_FROM_OTHER_ADDRESSES")
			if has != (elsewhere != "") || has && !strings.Contains(text, "Requests for "+elsewhere+" ") {
				t.Errorf("%s: %s warns %v, want the host name %q", what, from, got, elsewhere)
			}
			has = strings.Contains(text, "CRAWLERS_CHALLENGED_BY_ADDRESS")
			if has != (challenged > 0) || has && (!strings.Contains(text, fmt.Sprintf("published addresses: %d.", challenged)) ||
				!strings.Contains(text, "pass on the visitor's Host")) {
				t.Errorf("%s: %s warns %v, want %d challenged", what, from, got, challenged)
			}
		}
	}
	outside := request{peer: "203.0.113.5", agent: google, host: "shop.test"}
	inside := request{peer: "::ffff:66.249.64.5", agent: google, host: "shop.test"}
	foreign := inside
	foreign.host = "other.example"
	refused := outside
	refused.challenged = true

	challenge(true)
	checked(true)
	warned("no traffic", "", 0)
	// The warnings ask to turn forwarded headers on only when they are off.
	for _, trust := range []bool{false, true} {
		exec(`UPDATE apps SET proxy_config = jsonb_build_object('verify_crawler_addresses', true, 'trust_forwarded', $2::bool) WHERE id = $1`, f.appID, trust)
		reported(outside, refused)
		base := "/api/projects/" + f.project
		for _, path := range []string{"/apps/" + f.appID, "/agents/" + f.agentID + "/routes"} {
			got := call(t, f.app, http.MethodGet, base+path, f.tokens["owner"], nil).raw
			if strings.Contains(got, "turn on Trust X-Forwarded-For") == trust || !strings.Contains(got, "list it under Trusted proxies") {
				t.Errorf("trust_forwarded %t: %s", trust, got)
			}
		}
	}
	checked(true)
	reported()
	reported(outside)
	warned("a crawler from another address", "shop.test", 0)
	reported(outside, inside)
	warned("one from its own address", "", 0)
	// Somebody else's domain name at the origin: the site's own name still passes by name.
	reported(outside, outside, foreign)
	warned("its own address under another name", "shop.test", 0)
	reported(request{peer: "203.0.113.5", agent: ads, host: "shop.test"}, request{peer: "203.0.113.5", agent: "Mozilla/5.0 Chrome/140.0", host: "shop.test"},
		request{peer: "2001:db8::5", agent: "bingbot/2.0", host: "shop.test"})
	warned("nothing the agent checks", "", 0)

	// Challenged for the address: that name is checked, so it is not said to pass by name.
	old := refused
	old.hoursAgo = 30
	reported(outside, refused, refused, old)
	warned("challenged for the address", "", 2)
	reported(old)
	warned("challenged more than a day ago", "", 0)

	// Somebody else under the crawler's name, on a site where the crawler itself gets through.
	at := func(r request, hoursAgo int) request {
		r.hoursAgo = hoursAgo
		return r
	}
	bing := request{peer: "157.55.39.5", agent: "bingbot/2.0", host: "shop.test"}
	reported(at(inside, 5), at(refused, 1))
	warned("its own address only before the challenge", "", 1)
	reported(at(refused, 1), inside)
	warned("its own address since", "", 0)
	reported(at(refused, 3), at(inside, 2), at(refused, 1))
	warned("challenged again since it came from its own address", "", 2)
	reported(at(refused, 2), at(bing, 1))
	warned("another crawler from its address", "", 1)

	reported(outside, refused)
	challenge(false)
	warned("the challenge is off", "", 0)
	reported(outside)
	warned("traffic with the challenge off", "", 0)
	challenge(true)
	reported(outside, refused)
	checked(false)
	warned("the address is not checked", "", 0)

	// A request that an agent of another project recorded for this application is not counted.
	other := newMaintenanceFixture(t)
	checked(true)
	reported()
	insert(other.agentID, outside)
	insert(other.agentID, refused)
	warned("recorded by another project", "", 0)
}
