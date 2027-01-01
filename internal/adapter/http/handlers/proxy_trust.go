package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// crawlerRanges gives the published ranges of a search engine crawler; *agentserver.Server does.
type crawlerRanges interface{ CrawlerRanges(name string) []string }

// trafficWarnings returns, by app, the warnings that depend on the requests its agent reported. A failed
// read only leaves a warning out. Without ranges the crawler warnings are left out. configs holds the
// proxy_config of each app.
func trafficWarnings(ctx context.Context, repo *repository.Repository, ranges crawlerRanges, configs map[string]json.RawMessage, botNotices bool) map[string][]domain.ProxyWarning {
	appIDs := slices.Collect(maps.Keys(configs))
	trusted := func(id string) bool {
		pc, err := domain.ParseProxyConfig(configs[id])
		return err == nil && pc.TrustForwarded
	}
	out := map[string][]domain.ProxyWarning{}
	refused, err := repo.Edge.SettingsRefused(ctx, appIDs)
	if err != nil {
		slog.Warn("settings_refused_warning_read_failed", "err", err)
	}
	for id, st := range refused {
		out[id] = append(out[id], domain.SettingsRefusedWarning(strings.TrimRight(st.Detail, "."), st.RunningPrevious, st.Code == "listen_refused"))
	}
	ignored, err := repo.Edge.PolicyChoicesIgnored(ctx, appIDs)
	if err != nil {
		slog.Warn("policy_choices_warning_read_failed", "err", err)
	}
	for id, choices := range ignored {
		out[id] = append(out[id], domain.PolicyNeedsNewerAgentWarning(choices))
	}
	proxied, err := repo.App.BehindUntrustedProxy(ctx, appIDs)
	if err != nil {
		slog.Warn("untrusted_proxy_warning_read_failed", "err", err)
	}
	for id, noChallenge := range proxied {
		if noChallenge {
			out[id] = append(out[id], domain.ChallengeSkippedWarning())
		} else {
			out[id] = append(out[id], domain.ClientsShareAddressWarning())
		}
	}
	if ranges != nil {
		requests, err := repo.App.CrawlerRequests(ctx, appIDs)
		var challenged []domain.ChallengedCrawler
		if err == nil {
			challenged, err = repo.App.CrawlerChallenges(ctx, appIDs)
		}
		if err != nil {
			slog.Warn("crawler_address_warning_read_failed", "err", err)
		}
		for id, host := range domain.CrawlersFromElsewhere(requests, ranges.CrawlerRanges) {
			out[id] = append(out[id], domain.CrawlersElsewhereWarning(host, trusted(id)))
		}
		for id, n := range domain.OpenCrawlerChallenges(challenged, requests, ranges.CrawlerRanges) {
			out[id] = append(out[id], domain.CrawlersChallengedWarning(n, trusted(id)))
		}
	}
	// Read only for a caller that shows them: the refused requests of a week are slow to read for many apps.
	// Without bot_block the score only records, so nothing was refused and nothing is read.
	var scored []string
	for _, id := range appIDs {
		if pc, err := domain.ParseProxyConfig(configs[id]); botNotices && err == nil && pc.BotBlock != nil {
			scored = append(scored, id)
		}
	}
	programs, engines, err := repo.WAF.BotNotices(ctx, scored)
	if err != nil {
		slog.Warn("bot_notice_read_failed", "err", err)
	}
	for id, names := range engines {
		for _, name := range names {
			out[id] = append(out[id], domain.BotSearchEngineWarning(name))
		}
	}
	for id, n := range programs {
		out[id] = append(out[id], domain.BotProgramsWarning(n))
	}
	return out
}

// wantsBotNotices reports whether the caller asked for the warnings of the bad bot protection.
func wantsBotNotices(c fiber.Ctx) bool { return c.Query("bot_notices") == "true" }

// addTrafficWarnings adds those warnings to the apps that get them.
func addTrafficWarnings(ctx context.Context, repo *repository.Repository, ranges crawlerRanges, apps []repository.App, botNotices bool) {
	configs := make(map[string]json.RawMessage, len(apps))
	for i := range apps {
		configs[apps[i].ID] = apps[i].ProxyConfig
	}
	warnings := trafficWarnings(ctx, repo, ranges, configs, botNotices)
	for i := range apps {
		apps[i].ProxyWarnings = append(apps[i].ProxyWarnings, warnings[apps[i].ID]...)
	}
}

// withProxyAudit adds the settings of a proxy_config write that move traffic or trust to audit
// metadata: the client-IP trust settings (turning forwarded-header trust on, or changing which peers
// may name the client, moves every IP-keyed control of the app), and the paths that go to another
// backend, as path and address pairs (sending /api to another host must leave a trace). The list is
// left out when it is empty, so an earlier row keeps its form. body_spool, which says whether request
// bodies of the app may be written to disk, fingerprint_headers_any_peer, which says who may name the TLS
// fingerprint of a client, verify_crawler_addresses, which says whether a crawler's name alone passes
// the challenge, and block_details, which says what the block page shows, are recorded when the request
// sets them. bot_block and bot_exempt, which say what the bot score refuses and whom it leaves alone, are
// recorded the same way.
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
	if pc.FingerprintHeadersAnyPeer != nil {
		meta["fingerprint_headers_any_peer"] = *pc.FingerprintHeadersAnyPeer
	}
	if pc.VerifyCrawlerAddresses != nil {
		meta["verify_crawler_addresses"] = *pc.VerifyCrawlerAddresses
	}
	if pc.BlockDetails != nil {
		meta["block_details"] = *pc.BlockDetails
	}
	if pc.BotBlock != nil {
		meta["bot_block"] = *pc.BotBlock
	}
	if pc.BotExempt != nil {
		meta["bot_exempt"] = pc.BotExempt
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
