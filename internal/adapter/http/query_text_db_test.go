package httpadapter

import (
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// A list filter that holds text no row can have is the caller's error on every list, and other
// text, also outside ASCII, still filters.
func TestDBListFiltersRefuseUnstorableText(t *testing.T) {
	f := newDBFixture(t)
	app := seedContractFixture(t, f).params["appId"]
	project := "/api/projects/" + f.project
	for _, filter := range []string{
		"/apps/" + app + "/waf/decisions?q=",
		"/apps/" + app + "/waf/decisions?category=",
		"/apps/" + app + "/waf/decisions?action=",
		"/audit-log?action=",
		"/dashboard/logs?search=",
		"/waf-events/recent?action=",
	} {
		for _, text := range []string{"%00", "a%00b", "%ff"} {
			r := call(t, f.app, http.MethodGet, project+filter+text, f.tokens["owner"], nil)
			wantStatus(t, filter+text, r, fiber.StatusBadRequest, "VALIDATION_FAILED")
		}
		r := call(t, f.app, http.MethodGet, project+filter+"caf%C3%A9%25", f.tokens["owner"], nil)
		if r.status >= 500 || r.body["code"] == "VALIDATION_FAILED" {
			t.Errorf("%s with ordinary text: %d %s", filter, r.status, r.raw)
		}
	}
}
