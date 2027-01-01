package engine

import "slices"

// The WAF agent reports two capabilities in Hello.features: FeatureScriptRules when it can run script
// rules, FeatureNoScriptRules when it cannot (an earlier agent build without scripts), and
// FeatureMaintenanceMode when it can answer with the maintenance page, and FeatureTLSCertificates
// when it can serve TLS from the bundle. Other names (v1 agents) are ignored. Every agent gets the
// same bundle but for the challenge allowlist, which also names the good bots an agent cannot tell by
// their addresses (WithCrawlerNames, which looks at FeatureBotScore).

// FeatureScriptRules is the Hello.features entry a WAF agent sends when it can
// run script rules.
const FeatureScriptRules = "script_rules"

// FeatureNoScriptRules is the Hello.features entry a WAF agent sends when it
// cannot run script rules (an earlier agent build without scripts). A script rule
// then leaves every request of its application unfinished, which becomes LOG.
const FeatureNoScriptRules = "no_script_rules"

// AgentScriptRules says whether the WAF agent that sent these Hello.features
// can run script rules: false when it reports FeatureNoScriptRules, true when
// it reports FeatureScriptRules or any other feature (a v1 agent), nil when it
// reports none (an agent built before Hello.features existed cannot be told
// either way).
func AgentScriptRules(features []string) *bool {
	if len(features) == 0 {
		return nil
	}
	can := !slices.Contains(features, FeatureNoScriptRules)
	return &can
}

// FeatureMaintenanceMode is the Hello.features entry a WAF agent sends when it answers requests of an
// application in maintenance mode with the maintenance page. An agent without it ignores the
// maintenance key of the bundle, so visitors would still see the site.
const FeatureMaintenanceMode = "maintenance_mode"

// AgentMaintenanceMode says whether the WAF agent that sent these Hello.features supports
// maintenance mode. It is called for an agent that said Hello: an empty list comes from an agent
// built before Hello.features existed, which is older than maintenance mode, so the answer is no.
// Only an agent that never connected stays unknown, and that is the stored NULL, not a value of
// this function.
func AgentMaintenanceMode(features []string) *bool {
	can := slices.Contains(features, FeatureMaintenanceMode)
	return &can
}

// FeatureTLSCertificates is the Hello.features entry a WAF agent sends when it terminates TLS for
// the applications whose bundle entry says so: it accepts CertificateInstall and sends
// CertificateStatus. An agent without it ignores the tls key of the bundle, so no key is sent to it.
const FeatureTLSCertificates = "tls_certificates"

// AgentTLSCertificates says whether the WAF agent that sent these Hello.features serves TLS
// certificates. As for maintenance mode, an agent that said Hello with no such feature (an empty
// list included) is older than the feature, so the answer is no; only an agent that never
// connected stays unknown, and that is the stored NULL.
func AgentTLSCertificates(features []string) *bool {
	can := slices.Contains(features, FeatureTLSCertificates)
	return &can
}

// FeatureRuleEachValue is the Hello.features entry a WAF agent sends when it applies each_value in a
// condition of a custom rule. An agent without it skips the key and reads the rule as if it were absent.
const FeatureRuleEachValue = "rule_each_value"

// AgentRuleEachValue says whether the WAF agent that sent these Hello.features applies each_value. As
// for maintenance mode, an agent that said Hello without the name is older than it, so the answer is no;
// only an agent that never connected stays unknown, and that is the stored NULL.
func AgentRuleEachValue(features []string) *bool {
	can := slices.Contains(features, FeatureRuleEachValue)
	return &can
}

// FeatureRuleLongText is the Hello.features entry a WAF agent sends when a regex of a custom rule goes
// on reading a request head or field past the request's regex budget, with a lazy DFA of the pattern.
const FeatureRuleLongText = "rule_long_text"

// AgentRuleLongText says whether the WAF agent that sent these Hello.features reads long text so. As
// for each_value, an agent that said Hello without the name is older, so the answer is no.
func AgentRuleLongText(features []string) *bool {
	can := slices.Contains(features, FeatureRuleLongText)
	return &can
}

// The WAF agent names each part of the edge settings of an app that it applies from the bundle and
// reports in EdgeStatus: the main host redirect and the path prefix, compression, files from a
// folder, and the response cache. A build that has the cache sends FeatureEdgeCache whether or not
// its cache directory is usable (EdgeStatus says so), so a missing name means an older agent.
const (
	FeatureEdgeRedirects   = "edge_redirects"
	FeatureEdgeCompression = "edge_compression"
	FeatureEdgeStaticFiles = "edge_static_files"
	FeatureEdgeCache       = "edge_cache"
)

// FeaturePathUpstreams is the Hello.features entry of a WAF agent that sends the requests under some
// paths to another backend (proxy_config.path_upstreams). An agent without it ignores the list and
// sends those requests to the main backend. It is stored like the edge names but is not an edge part:
// it has no EdgeStatus entry and no part of its own in Any.
const FeaturePathUpstreams = "path_upstreams"

// FeatureBodySpool is the Hello.features entry of a WAF agent that writes long request bodies to
// files and leaves those of an app with proxy_config.body_spool false in memory. An agent without it
// writes no request body to a file.
const FeatureBodySpool = "body_spool"

// FeatureFingerprintHeaders is the Hello.features entry of a WAF agent that takes
// proxy_config.fingerprint_headers_any_peer. An agent without it reads the JA4 and JA3 headers from any
// client of an app it does not serve over TLS.
const FeatureFingerprintHeaders = "fingerprint_headers"

// FeatureCrawlerAddresses is the Hello.features entry of a WAF agent that takes
// proxy_config.verify_crawler_addresses. An agent without it lets a crawler of the allowlist through by
// its User-Agent alone.
const FeatureCrawlerAddresses = "crawler_addresses"

// FeatureBotScore is the Hello.features entry of a WAF agent that gives each request a bot score. An
// agent without it sends no bot_score, so proxy_config.bot_block blocks nothing there.
const FeatureBotScore = "bot_score"

// FeaturePolicyChoices is the Hello.features entry of a WAF agent that applies access_below, access_open,
// on_failure, ipv6_network, count_window_sec, challenge.follow_mode, match_script and on_decompress_limit of a
// policy, and clears every block of the block
// policy for an address it is told to unblock. An agent without it ignores those keys.
const FeaturePolicyChoices = "policy_choices"

// EdgeFeatures says which parts of the edge settings a WAF agent reported in Hello, whether it
// sends paths to their own backends, whether it takes proxy_config.body_spool,
// proxy_config.fingerprint_headers_any_peer and proxy_config.verify_crawler_addresses, and whether it
// scores bots and applies the policy choices of 2.4.0.
type EdgeFeatures struct {
	Redirects, Compression, StaticFiles, Cache, PathUpstreams, BodySpool, FingerprintHeaders, CrawlerAddresses, BotScore, PolicyChoices bool
}

// AgentEdgeFeatures reads the edge features of an agent that said Hello. As for TLS, an agent that
// sent a list without a name is older than that part, so the answer is false; only an agent that
// never connected stays unknown, and that is the stored NULL.
func AgentEdgeFeatures(features []string) EdgeFeatures {
	return EdgeFeatures{
		Redirects:     slices.Contains(features, FeatureEdgeRedirects),
		Compression:   slices.Contains(features, FeatureEdgeCompression),
		StaticFiles:   slices.Contains(features, FeatureEdgeStaticFiles),
		Cache:         slices.Contains(features, FeatureEdgeCache),
		PathUpstreams: slices.Contains(features, FeaturePathUpstreams),
		BodySpool:     slices.Contains(features, FeatureBodySpool),

		FingerprintHeaders: slices.Contains(features, FeatureFingerprintHeaders),
		CrawlerAddresses:   slices.Contains(features, FeatureCrawlerAddresses),
		BotScore:           slices.Contains(features, FeatureBotScore),
		PolicyChoices:      slices.Contains(features, FeaturePolicyChoices),
	}
}

// Any says whether the agent sends EdgeStatus: it has at least one of the four edge features.
func (e EdgeFeatures) Any() bool { return e.Redirects || e.Compression || e.StaticFiles || e.Cache }
