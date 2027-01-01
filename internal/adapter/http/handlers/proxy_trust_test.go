package handlers

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func TestWithProxyAudit(t *testing.T) {
	base := func() map[string]any { return map[string]any{"name": "app"} }

	if got := withProxyAudit(base(), nil); !reflect.DeepEqual(got, base()) {
		t.Fatalf("no proxy_config: %v", got)
	}
	if got := withProxyAudit(base(), json.RawMessage(`not json`)); !reflect.DeepEqual(got, base()) {
		t.Fatalf("unparseable proxy_config: %v", got)
	}
	got := withProxyAudit(base(), json.RawMessage(`{"trust_forwarded":true,"trusted_proxies":["10.0.0.0/8"]}`))
	if got["trust_forwarded"] != true || !reflect.DeepEqual(got["trusted_proxies"], []string{"10.0.0.0/8"}) {
		t.Fatalf("trusted list: %v", got)
	}
	got = withProxyAudit(base(), json.RawMessage(`{}`))
	if got["trust_forwarded"] != false || !reflect.DeepEqual(got["trusted_proxies"], []string{}) {
		t.Fatalf("absent keys: %v", got)
	}
	if _, ok := got["path_upstreams"]; ok {
		t.Fatalf("no list leaves the key out: %v", got)
	}
	// A key in another case counts, as in the bundle; the address loses a user name.
	got = withProxyAudit(base(), json.RawMessage(`{"Path_Upstreams":[{"path":"/api","upstream_url":"https://u:p@api.example.com:8443"},{"path":"/ws","upstream_url":"http://127.0.0.1:8080","strip_path":true}]}`))
	want := []map[string]string{{"path": "/api", "upstream_url": "https://api.example.com:8443"}, {"path": "/ws", "upstream_url": "http://127.0.0.1:8080"}}
	if !reflect.DeepEqual(got["path_upstreams"], want) {
		t.Fatalf("path_upstreams: %v", got["path_upstreams"])
	}
	got = withProxyAudit(base(), json.RawMessage(`{"path_upstreams":[]}`))
	if _, ok := got["path_upstreams"]; ok {
		t.Fatalf("an empty list leaves the key out: %v", got)
	}
}

func TestWithProxyAuditRecordsSwitches(t *testing.T) {
	for _, key := range []string{"body_spool", "fingerprint_headers_any_peer", "verify_crawler_addresses", "block_details"} {
		for _, on := range []bool{true, false} {
			got := withProxyAudit(map[string]any{}, json.RawMessage(fmt.Sprintf(`{%q:%t}`, key, on)))
			if got[key] != on {
				t.Errorf("%s %t: metadata %v", key, on, got)
			}
		}
		if got := withProxyAudit(map[string]any{}, json.RawMessage(`{"max_conns":1}`)); got[key] != nil {
			t.Errorf("a write without %s: metadata %v", key, got)
		}
	}
}
