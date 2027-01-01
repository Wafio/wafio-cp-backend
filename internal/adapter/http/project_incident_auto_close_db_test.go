package httpadapter

import (
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v3"
)

// incident_auto_close is off for a new project, changes only when an update sends it, and the
// change is in the audit log with the old and new value.
func TestDBProjectIncidentAutoClose(t *testing.T) {
	f := newDBFixture(t)
	url := "/api/projects/" + f.project
	want := func(on bool) {
		t.Helper()
		if r := call(t, f.app, http.MethodGet, url, f.tokens["viewer"], nil); r.status != 200 || r.body["incident_auto_close"] != on {
			t.Fatalf("GET: %d %s, want incident_auto_close %v", r.status, r.raw, on)
		}
		r := call(t, f.app, http.MethodGet, "/api/projects", f.tokens["viewer"], nil)
		list, _ := r.body["projects"].([]any)
		if len(list) != 1 || list[0].(map[string]any)["incident_auto_close"] != on {
			t.Fatalf("list: %d %s, want incident_auto_close %v", r.status, r.raw, on)
		}
	}
	put := func(as string, body map[string]any, status int) {
		t.Helper()
		if r := call(t, f.app, http.MethodPut, url, f.tokens[as], body); r.status != status {
			t.Fatalf("PUT %v as %s: %d %s, want %d", body, as, r.status, r.raw, status)
		}
	}
	// change returns the incident_auto_close metadata of the newest project.updated entry.
	change := func() any {
		t.Helper()
		r := call(t, f.app, http.MethodGet, url+"/audit-log?action=project.updated&limit=1", f.tokens["viewer"], nil)
		events, _ := r.body["events"].([]any)
		if len(events) != 1 {
			t.Fatalf("audit log: %d %s", r.status, r.raw)
		}
		meta, _ := events[0].(map[string]any)["metadata"].(map[string]any)
		return meta["incident_auto_close"]
	}

	want(false)
	put("viewer", map[string]any{"name": "contract", "incident_auto_close": true}, fiber.StatusForbidden)
	want(false)

	put("memberA", map[string]any{"name": "contract", "incident_auto_close": true}, fiber.StatusOK)
	want(true)
	if got, _ := change().(map[string]any); got["old"] != false || got["new"] != true {
		t.Fatalf("audit after switching on: %v", got)
	}

	put("memberA", map[string]any{"name": "renamed"}, fiber.StatusOK)
	want(true)
	if got := change(); got != nil {
		t.Fatalf("an update that leaves the setting alone recorded %v", got)
	}

	put("memberA", map[string]any{"name": "renamed", "incident_auto_close": false}, fiber.StatusOK)
	want(false)
	if got, _ := change().(map[string]any); got["old"] != true || got["new"] != false {
		t.Fatalf("audit after switching off: %v", got)
	}
}
