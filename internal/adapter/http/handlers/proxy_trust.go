package handlers

import (
	"encoding/json"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// withProxyAudit adds the settings of a proxy_config write that move traffic or trust to audit
// metadata: the client-IP trust settings (turning forwarded-header trust on, or changing which peers
// may name the client, moves every IP-keyed control of the app), and the paths that go to another
// backend, as path and address pairs (sending /api to another host must leave a trace). The list is
// left out when it is empty, so an earlier row keeps its form. body_spool, which says whether request
// bodies of the app may be written to disk, is recorded when the request sets it.
// Nothing is added when the request did not carry a proxy_config.
func withProxyAudit(meta map[string]any, raw json.RawMessage) map[string]any {
	if len(raw) == 0 {
		return meta
	}
	pc, err := domain.ParseProxyConfig(raw)
	if err != nil {
		return meta
	}
	proxies := pc.TrustedProxies
	if proxies == nil {
		proxies = []string{}
	}
	meta["trust_forwarded"] = pc.TrustForwarded
	meta["trusted_proxies"] = proxies
	if pc.BodySpool != nil {
		meta["body_spool"] = *pc.BodySpool
	}
	if len(pc.PathUpstreams) > 0 {
		paths := make([]map[string]string, len(pc.PathUpstreams))
		for i, p := range pc.PathUpstreams {
			paths[i] = map[string]string{"path": p.Path, "upstream_url": domain.StripURLUserinfo(p.UpstreamURL)}
		}
		meta["path_upstreams"] = paths
	}
	return meta
}
