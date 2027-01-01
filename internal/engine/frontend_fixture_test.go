package engine

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/testutil/jsonfixture"
)

// The dashboard's policy editor starts from these defaults; its tests read the copy of this file.
func TestFrontendDefaultsFixture(t *testing.T) {
	jsonfixture.Check(t, "../../test/frontend-fixtures/defaults.json", struct {
		DefaultRules json.RawMessage `json:"default_rules"`
	}{DefaultRulesJSON()})
}

// The dashboard's good bot editor refuses a User-Agent text that these browsers hold, as the server does.
func TestFrontendBrowserUserAgentsFixture(t *testing.T) {
	jsonfixture.Check(t, "../../test/frontend-fixtures/browser-user-agents.json", browserUserAgents)
}

// The dashboard's maintenance tab checks its form against these limits and previews the standard page.
func TestFrontendMaintenanceFixture(t *testing.T) {
	type limits struct {
		MessageChars   int `json:"message_chars"`
		CustomHTMLSize int `json:"custom_html_bytes"`
		AllowIPs       int `json:"allow_ips"`
		AllowPaths     int `json:"allow_paths"`
		PathBytes      int `json:"path_bytes"`
		EndTimeMaxDays int `json:"end_time_max_days"`
		// AgentBundleBytes is the largest bundle an agent accepts; the custom pages of all applications
		// of one agent count toward it.
		AgentBundleBytes int `json:"agent_bundle_bytes"`
	}
	jsonfixture.Check(t, "../../test/frontend-fixtures/maintenance.json", struct {
		DefaultMessage string `json:"default_message"`
		StockHTML      string `json:"stock_html"`
		Limits         limits `json:"limits"`
	}{DefaultMaintenanceMessage, StockMaintenanceHTML, limits{
		domain.MaintenanceMessageChars, domain.MaintenanceCustomHTMLSize, domain.MaintenanceMaxIPs,
		domain.MaintenanceMaxPaths, domain.MaintenancePathBytes, domain.MaintenanceEndMaxDays, MaxAgentBundleBytes,
	}})
}

// policy-absent-keys.json says what a policy key means when a stored policy lacks it. The dashboard and the WAF agent
// test their own reading against copies of it. Here: a policy with only that key is taken with this value, and no key
// of the two default documents is missing from the table.
func TestFrontendPolicyAbsentKeysFixture(t *testing.T) {
	raw, err := os.ReadFile("../../test/frontend-fixtures/policy-absent-keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		AbsentMeans map[string]any    `json:"absent_means"`
		NoDefault   map[string]string `json:"no_default"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for key, value := range table.AbsentMeans {
		doc := value
		parts := strings.Split(key, ".")
		for i := len(parts) - 1; i >= 0; i-- {
			doc = map[string]any{parts[i]: doc}
		}
		one, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateRulesJSONForSave(one); err != nil {
			t.Errorf("%s: %v", key, err)
		}
	}
	for name, rules := range map[string][]byte{"stored default": DefaultRulesJSON(), "new project": NewProjectRulesJSON()} {
		var doc map[string]any
		if err := json.Unmarshal(rules, &doc); err != nil {
			t.Fatal(err)
		}
		var walk func(prefix string, v any)
		walk = func(prefix string, v any) {
			_, absent := table.AbsentMeans[prefix]
			_, none := table.NoDefault[prefix]
			members, object := v.(map[string]any)
			switch {
			// The template version is the control plane's own.
			case absent, none, prefix == "challenge.template_version":
			case object:
				for k, member := range members {
					walk(strings.TrimPrefix(prefix+"."+k, "."), member)
				}
			default:
				t.Errorf("%s: %s is not in the table", name, prefix)
			}
		}
		walk("", doc)
	}
}
