package repository

import (
	"context"
	"encoding/json"
	"fmt"
)

// SetRouting stores the listen_host and upstream_url used by WAF agents when
// forwarding traffic for this application.
func (r *AppRepo) SetRouting(ctx context.Context, appID, listenHost, upstreamURL string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE apps
		   SET listen_host  = NULLIF($2,''),
		       upstream_url = NULLIF($3,''),
		       updated_at   = NOW()
		 WHERE id = $1`, appID, listenHost, upstreamURL)
	return err
}

// SetInlineProxy stores the listen_host, listen_port, and upstream_url for a
// WAF inline proxy route. The agent binds listen_host:listen_port and forwards
// traffic to upstream_url.
func (r *AppRepo) SetInlineProxy(ctx context.Context, appID, listenHost string, listenPort int, upstreamURL string) error {
	var portVal interface{}
	if listenPort > 0 {
		portVal = listenPort
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE apps
		   SET listen_host  = NULLIF($2,''),
		       listen_port  = $3,
		       upstream_url = NULLIF($4,''),
		       updated_at   = NOW()
		 WHERE id = $1`, appID, listenHost, portVal, upstreamURL)
	return err
}

// SetFCGIConfig persists the FastCGI document root, index file and keep-alive
// choice for an app (migrations 000044, 000123). Empty strings are stored as
// empty (not NULL) to allow clearing previously set values.
func (r *AppRepo) SetFCGIConfig(ctx context.Context, appID, docRoot, index string, keepConn bool) error {
	if index == "" {
		index = "index.php"
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE apps
		   SET fcgi_doc_root  = $2,
		       fcgi_index     = $3,
		       fcgi_keep_conn = $4,
		       updated_at     = NOW()
		 WHERE id = $1`, appID, docRoot, index, keepConn)
	return err
}

// writtenProxyConfig is the SQL of the proxy_config that a write of the JSON document in param leaves.
// A key named here that the write does not set keeps its stored value: a client that does not know it
// sends the object without it.
func writtenProxyConfig(param string) string {
	return fmt.Sprintf(`(COALESCE(NULLIF(%[1]s::jsonb, 'null'), '{}') || jsonb_strip_nulls(jsonb_build_object(
  'body_spool', CASE WHEN %[1]s::jsonb->>'body_spool' IS NULL THEN proxy_config->'body_spool' END,
  'block_details', CASE WHEN %[1]s::jsonb->>'block_details' IS NULL THEN proxy_config->'block_details' END,
  'fingerprint_headers_any_peer', CASE WHEN %[1]s::jsonb->>'fingerprint_headers_any_peer' IS NULL
   THEN proxy_config->'fingerprint_headers_any_peer' END,
  'verify_crawler_addresses', CASE WHEN %[1]s::jsonb->>'verify_crawler_addresses' IS NULL
   THEN proxy_config->'verify_crawler_addresses' END,
  'bot_block', CASE WHEN %[1]s::jsonb->>'bot_block' IS NULL THEN proxy_config->'bot_block' END,
  'bot_exempt', CASE WHEN %[1]s::jsonb->>'bot_exempt' IS NULL THEN proxy_config->'bot_exempt' END)))`, param)
}

// SetProxyConfig persists the per-app reverse-proxy config (migration 000061) and returns what is stored.
// raw must be valid JSON already validated by the caller; empty → "{}".
func (r *AppRepo) SetProxyConfig(ctx context.Context, appID string, raw []byte) (json.RawMessage, error) {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var stored json.RawMessage
	err := r.pool.QueryRow(ctx, `
		UPDATE apps
		   SET proxy_config = `+writtenProxyConfig("$2")+`,
		       updated_at   = NOW()
		 WHERE id = $1
		 RETURNING proxy_config`, appID, string(raw)).Scan(&stored)
	return stored, err
}
