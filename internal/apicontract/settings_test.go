package apicontract

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

const settingsTable = "../../test/settings.txt"

// settingOperations are the writes that store a setting, by the page that sends them.
var settingOperations = []struct{ page, key string }{
	{"policy", "PUT /api/projects/{id}/config"},
	{"custom rule", "POST /api/projects/{id}/apps/{appId}/custom-rules"},
	{"application", "PUT /api/projects/{id}/apps/{appId}"},
	{"application on an agent", "PUT /api/projects/{id}/agents/{agentId}/routes/{appId}"},
	{"application agent", "PUT /api/projects/{id}/apps/{appId}/waf-agent"},
	{"bots card", "PUT /api/projects/{id}/apps/{appId}/bots"},
	{"cache", "PUT /api/projects/{id}/apps/{appId}/delivery/cache"},
	{"compression", "PUT /api/projects/{id}/apps/{appId}/delivery/compression"},
	{"static files", "PUT /api/projects/{id}/apps/{appId}/delivery/static-files"},
	{"maintenance", "PUT /api/projects/{id}/apps/{appId}/maintenance"},
	{"tls", "PUT /api/projects/{id}/apps/{appId}/tls"},
	{"agent connections", "PUT /api/projects/{id}/agents/{agentId}/connection-limit"},
	{"agent port", "PUT /api/projects/{id}/agents/{agentId}/proxy-port"},
	{"project", "PUT /api/projects/{id}"},
	{"credential", "POST /api/projects/{id}/agent-grpc-credentials"},
	{"firewall", "PUT /api/projects/{id}/host/config"},
	{"firewall blocklist", "POST /api/projects/{id}/host/blocklist"},
	{"firewall allowlist", "POST /api/projects/{id}/host/allowlist"},
	{"firewall egress", "POST /api/projects/{id}/host/egress-blocklist"},
	{"firewall countries", "PUT /api/projects/{id}/host/geo/blocked"},
	{"port rule", "POST /api/projects/{id}/host/port-policies"},
	{"port defaults", "PUT /api/projects/{id}/host/port-policies/config"},
	{"trace", "PUT /api/projects/{id}/host/trace/config"},
	{"kill blocking", "PUT /api/projects/{id}/host/trace/kill-blocking"},
	{"trace policy", "POST /api/projects/{id}/host/trace/policies"},
	{"detection rule", "POST /api/projects/{id}/host/trace/rules"},
	{"correlation rule", "POST /api/projects/{id}/correlation-rules"},
	{"retention", "PUT /api/admin/storage/retention"},
	{"storage budget", "PUT /api/admin/storage/budget"},
	{"mail", "PUT /api/admin/smtp-settings"},
	{"security data", "POST /api/admin/security-data/update"},
	{"malware credentials", "PUT /api/admin/security-data/malware-credentials"},
}

// otherWrites store no setting of their own: actions, sign-in, what agents send, and second ways to write a setting
// that settingOperations lists already.
const otherWrites = `
POST /api/account/logout-all
POST /api/admin/invites
POST /api/admin/smtp-settings/test
POST /api/admin/users
POST /api/admin/users/{userId}/reset-password
POST /api/auth/forgot-password
POST /api/auth/reset-password
POST /api/internal/host-enroll
POST /api/internal/host/ingest
POST /api/invite/{token}/accept
POST /api/login
POST /api/login/2fa
POST /api/profile/2fa/backup-codes/regenerate
POST /api/profile/2fa/disable
POST /api/profile/2fa/enable
POST /api/profile/2fa/setup
POST /api/projects
POST /api/projects/{id}/agents
POST /api/projects/{id}/agents/{agentId}/routes
POST /api/projects/{id}/apps
POST /api/projects/{id}/apps/{appId}/bots/seen
POST /api/projects/{id}/apps/{appId}/cache/purge
POST /api/projects/{id}/apps/{appId}/custom-rules/validate
POST /api/projects/{id}/apps/{appId}/custom-rules/validate-gui
POST /api/projects/{id}/apps/{appId}/tls/acme
POST /api/projects/{id}/apps/{appId}/tls/certificate
POST /api/projects/{id}/apps/{appId}/waf/config-history/{revision}/rollback
POST /api/projects/{id}/apps/{appId}/waf/decisions/{decisionId}/feedback
POST /api/projects/{id}/apps/{appId}/waf/decisions/{decisionId}/let-in
POST /api/projects/{id}/config-history/{revision}/rollback
POST /api/projects/{id}/host/agents
POST /api/projects/{id}/host/behaviour/accept
POST /api/projects/{id}/host/incidents/{iid}/ack
POST /api/projects/{id}/host/incidents/{iid}/resolve
POST /api/projects/{id}/hosts
POST /api/projects/{id}/hosts/apply/detection-rules
POST /api/projects/{id}/hosts/apply/firewall
POST /api/projects/{id}/hosts/apply/trace-policies
POST /api/projects/{id}/hosts/{hostId}/revoke
POST /api/projects/{id}/hosts/{hostId}/rotate-key
POST /api/projects/{id}/hosts/labels
POST /api/projects/{id}/host/trace/rules/{ruleId}/toggle
POST /api/projects/{id}/members
POST /api/projects/{id}/members/invite
POST /api/projects/{id}/stream-ticket
POST /api/register/invite
PUT /api/admin/users/{userId}
PUT /api/me
PUT /api/me/password
PUT /api/projects/{id}/agents/{agentId}/routes/{appId}/config
PUT /api/projects/{id}/apps/{appId}/custom-rules/{ruleId}
PUT /api/projects/{id}/correlation-rules/{ruleId}
PUT /api/projects/{id}/host/trace/policies/{policyId}
PUT /api/projects/{id}/host/trace/rules/{ruleId}
PUT /api/projects/{id}/members/{userId}
`

// settingKeys adds the dotted name of every value the schema takes; [] is a list, {} a map.
func settingKeys(ref *openapi3.SchemaRef, name string, above []*openapi3.Schema, into map[string]bool) {
	if ref == nil || ref.Value == nil || slices.Contains(above, ref.Value) {
		into[name] = true
		return
	}
	s := ref.Value
	above = append(slices.Clone(above), s)
	leaf := true
	for _, group := range []openapi3.SchemaRefs{s.AllOf, s.OneOf, s.AnyOf} {
		for _, part := range group {
			if v := part.Value; v != nil && (len(v.Properties) > 0 || v.Items != nil || len(v.AllOf)+len(v.OneOf)+len(v.AnyOf) > 0) {
				settingKeys(part, name, above, into)
				leaf = false
			}
		}
	}
	for key, value := range s.Properties {
		settingKeys(value, strings.TrimPrefix(name+"."+key, "."), above, into)
		leaf = false
	}
	if s.Items != nil {
		settingKeys(s.Items, name+"[]", above, into)
		leaf = false
	}
	if s.AdditionalProperties.Schema != nil {
		settingKeys(s.AdditionalProperties.Schema, name+"{}", above, into)
		leaf = false
	}
	if leaf {
		into[name] = true
	}
}

// Every setting has a line in test/settings.txt. The release check asks for each line how the setting was
// tried on a running system, so a new setting cannot be forgotten there. WAFIO_UPDATE_SETTINGS=1 writes the file.
func TestEverySettingHasALine(t *testing.T) {
	spec, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	listed := strings.Fields(strings.ReplaceAll(otherWrites, " /", "_/"))
	for _, operation := range settingOperations {
		listed = append(listed, strings.Replace(operation.key, " ", "_", 1))
	}
	for key, op := range spec.byID {
		if slices.Contains([]string{"PUT", "POST", "PATCH"}, op.method) && !slices.Contains(listed, strings.Replace(key, " ", "_", 1)) {
			t.Errorf("%s is new: add it to settingOperations if it stores a setting, else to otherWrites", key)
		}
	}
	var want []string
	for _, operation := range settingOperations {
		op := spec.byID[operation.key]
		if op == nil || op.op.RequestBody == nil {
			t.Fatalf("%s takes no body in the API description", operation.key)
		}
		keys := map[string]bool{}
		for _, media := range op.op.RequestBody.Value.Content {
			settingKeys(media.Schema, "", nil, keys)
		}
		for key := range keys {
			want = append(want, operation.page+"\t"+key)
		}
	}
	slices.Sort(want)
	if os.Getenv("WAFIO_UPDATE_SETTINGS") != "" {
		if err := os.WriteFile(settingsTable, []byte(strings.Join(want, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(settingsTable)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("no line in test/settings.txt for the setting %q", line)
		}
	}
	for _, line := range got {
		if !slices.Contains(want, line) {
			t.Errorf("test/settings.txt names %q, which the API does not take", line)
		}
	}
}
