package handlers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// A section that is there with bot protection off, such as one that only keeps the good bot list, is
// not recorded as enabled.
func TestConfigAuditRecordsWhetherBotProtectionIsOn(t *testing.T) {
	for rules, want := range map[string]bool{
		`{}`:                                   false,
		`{"bot_protection":{"good_bots":[]}}`:  false,
		`{"bot_protection":{"enabled":false}}`: false,
		`{"bot_protection":{"enabled":true}}`:  true,
	} {
		parsed, err := engine.LoadRuleMapFromJSON([]byte(rules))
		if err != nil {
			t.Fatal(err)
		}
		if got := buildConfigMeta(parsed, []byte(rules), nil)["bot_protection_enabled"]; got != want {
			t.Errorf("%s: bot_protection_enabled %v, want %v", rules, got, want)
		}
	}
}

// The audit log holds the policy without its credentials, the signing secret of the challenge included.
func TestConfigAuditLeavesTheSigningSecretOut(t *testing.T) {
	rules, err := newProjectRules()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Challenge struct {
			SecretKey string `json:"secret_key"`
		} `json:"challenge"`
	}
	if err := json.Unmarshal(rules, &doc); err != nil || doc.Challenge.SecretKey == "" {
		t.Fatalf("no signing secret: %v", err)
	}
	parsed, err := engine.LoadRuleMapFromJSON(rules)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := json.Marshal(buildConfigMeta(parsed, rules, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(meta), doc.Challenge.SecretKey) || !strings.Contains(string(meta), `"rules_json"`) {
		t.Errorf("audit metadata: %s", meta)
	}
}
