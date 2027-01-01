package httpadapter

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// Reads and saves of the WAF rules name the templates that are the customer's own, beside the document.
func TestDBConfigAnswersNameTheOwnPages(t *testing.T) {
	f := newDBFixture(t)
	f.seedConfig(t)
	tok := f.tokens["owner"]
	agentID, appID := createTestRoute(t, f, "own-pages", 8291, nil)
	projectURL := "/api/projects/" + f.project + "/config"
	appURL := "/api/projects/" + f.project + "/agents/" + agentID + "/routes/" + appID + "/config"

	// answer checks the field of an answer, and that the document does not hold it.
	answer := func(what string, r testResponse, want ...any) {
		t.Helper()
		wantStatus(t, what, r, fiber.StatusOK, "")
		if want == nil {
			want = []any{}
		}
		if got := r.body["own_pages"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: own_pages %#v, want %v", what, got, want)
		}
		if doc, ok := r.body["rules_json"].(map[string]any); ok && doc["own_pages"] != nil {
			t.Errorf("%s: the document holds own_pages", what)
		}
	}
	get := func(url string) testResponse { return call(t, f.app, http.MethodGet, url, tok, nil) }
	put := func(url string, rules map[string]any) testResponse {
		revision := get(url).body["config_revision"]
		return call(t, f.app, http.MethodPut, url, tok, map[string]any{"expected_revision": revision, "rules_json": rules})
	}
	challenge := func(pages map[string]any) map[string]any {
		block := map[string]any{"enabled": true}
		for k, v := range pages {
			block[k] = v
		}
		return map[string]any{"challenge": block}
	}

	answer("a project read without pages", get(projectURL))
	answer("an application read that inherits", get(appURL))
	rules := challenge(map[string]any{
		"custom_js_challenge_html": engine.DefaultCustomJSChallengeHTML + "\n",
		"custom_block_html":        "<p>ours</p>",
		"custom_waf_block_json":    "",
	})
	answer("a project save", put(projectURL, rules), "custom_block_html")
	answer("a project read", get(projectURL), "custom_block_html")

	// The application has no policy of its own, then one without a challenge block: the project's pages show.
	answer("an application read that inherits own pages", get(appURL), "custom_block_html")
	answer("a save of an application without a challenge block", put(appURL, map[string]any{}), "custom_block_html")
	answer("its read", get(appURL), "custom_block_html")
	answer("a save of an application with its own block", put(appURL, challenge(map[string]any{"custom_geo_block_html": "<p>mine</p>"})), "custom_geo_block_html")
	// The read fills the other templates with the built-in texts, and they stay built-in when saved back.
	read := get(appURL)
	answer("its read", read, "custom_geo_block_html")
	doc, _ := read.body["rules_json"].(map[string]any)
	answer("that document saved back", put(appURL, doc), "custom_geo_block_html")
}
