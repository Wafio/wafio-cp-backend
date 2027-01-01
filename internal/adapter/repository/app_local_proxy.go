package repository

import (
	"context"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// untrustedProxyMinRequests is how many of the last requests must all carry forwarded headers before a peer with a
// public address counts as a proxy: any visitor can send these headers.
const untrustedProxyMinRequests = 20

// BehindUntrustedProxy returns those of appIDs that a proxy stands in front of while trust_forwarded is off, so all
// clients have the address of that proxy: one of the last requests of the day reached the agent from a local address
// with forwarded headers, or all of them had such headers. The value says whether that also ends the challenge: it is
// on and skips local clients. An app without challenge settings of its own takes those of the project.
func (r *AppRepo) BehindUntrustedProxy(ctx context.Context, appIDs []string) (map[string]bool, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT a.id::text, COALESCE(d.remote_addr, ''), COUNT(*), COUNT(*) FILTER (WHERE d.forwarded),
			COALESCE(ch.cfg->>'enabled' = 'true', false) AND ch.cfg->>'allow_local_ips' IS DISTINCT FROM 'false'
		FROM apps a
		LEFT JOIN app_configs ac ON ac.app_id = a.id
		LEFT JOIN project_configs pc ON pc.project_id = a.project_id
		CROSS JOIN LATERAL (SELECT COALESCE(ac.rules_json->'challenge', pc.rules_json->'challenge') AS cfg) ch
		CROSS JOIN LATERAL (
			SELECT w.remote_addr, EXISTS (
				SELECT 1 FROM jsonb_object_keys(CASE WHEN jsonb_typeof(w.request_headers) = 'object'
					THEN w.request_headers ELSE '{}'::jsonb END) name
				WHERE lower(replace(name, '_', '-')) IN ('x-forwarded-for', 'x-real-ip')) AS forwarded
			FROM waf_decisions w
			JOIN agents ag ON ag.id = w.agent_id AND ag.project_id = a.project_id
			WHERE w.app_id = a.id AND w.recorded_at > NOW() - INTERVAL '1 day'
			ORDER BY w.recorded_at DESC LIMIT 100) d
		WHERE a.id = ANY($1::uuid[])
		  AND a.proxy_config->>'trust_forwarded' IS DISTINCT FROM 'true'
		GROUP BY a.id, d.remote_addr, ch.cfg`, appIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	type count struct{ all, forwarded int }
	seen := map[string]count{}
	for rows.Next() {
		var app, peer string
		var n count
		var challenge bool
		if err := rows.Scan(&app, &peer, &n.all, &n.forwarded, &challenge); err != nil {
			return nil, err
		}
		if n.forwarded > 0 && domain.IsLocalPeer(peer) {
			out[app] = challenge
		}
		seen[app] = count{seen[app].all + n.all, seen[app].forwarded + n.forwarded}
	}
	for app, n := range seen {
		if _, local := out[app]; !local && n.all >= untrustedProxyMinRequests && n.forwarded == n.all {
			out[app] = false
		}
	}
	return out, rows.Err()
}

// crawlerCheckedApps selects the apps of $1 that check the address of search engines and have the challenge on.
const crawlerCheckedApps = `
	WITH checked AS (
		SELECT a.id, a.project_id FROM apps a
		LEFT JOIN app_configs ac ON ac.app_id = a.id
		LEFT JOIN project_configs pc ON pc.project_id = a.project_id
		WHERE a.id = ANY($1::uuid[])
		  AND a.proxy_config->>'verify_crawler_addresses' = 'true'
		  AND COALESCE(ac.rules_json->'challenge', pc.rules_json->'challenge')->>'enabled' = 'true')
`

// CrawlerRequests returns the last requests of each of appIDs within a week that name a search engine crawler.
// Only apps that check the address of search engines and have the challenge on are read. Bing's advertising
// crawler is left out, as the agent does not check it. The condition on user_agent is that of the index
// waf_decisions_crawler_app_recorded_at.
func (r *AppRepo) CrawlerRequests(ctx context.Context, appIDs []string) ([]domain.CrawlerRequest, error) {
	rows, err := r.pool.Query(ctx, crawlerCheckedApps+`
		SELECT a.id::text, COALESCE(d.host, ''),
			CASE WHEN d.user_agent ILIKE '%googlebot%' THEN 'Googlebot' ELSE 'Bingbot' END,
			COALESCE(d.remote_addr, ''), d.challenged, d.recorded_at
		FROM checked a
		CROSS JOIN LATERAL (
			SELECT w.host, w.remote_addr, w.user_agent, w.recorded_at, COALESCE(w.categories @> '{CrawlerAddress}', false) AS challenged
			FROM waf_decisions w
			JOIN agents ag ON ag.id = w.agent_id AND ag.project_id = a.project_id
			WHERE w.app_id = a.id AND w.recorded_at > NOW() - INTERVAL '7 days'
			  AND w.user_agent ~* 'googlebot|bingbot' AND w.user_agent !~* 'adidxbot'
			ORDER BY w.recorded_at DESC LIMIT 500) d`, appIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.CrawlerRequest
	for rows.Next() {
		var req domain.CrawlerRequest
		if err := rows.Scan(&req.AppID, &req.Host, &req.Crawler, &req.ClientIP, &req.Challenged, &req.At); err != nil {
			return nil, err
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

// CrawlerChallenges returns, by app and crawler, the requests of the last day that named a search engine crawler
// and were challenged for coming from outside its published addresses. It reads the apps that CrawlerRequests
// reads.
func (r *AppRepo) CrawlerChallenges(ctx context.Context, appIDs []string) ([]domain.ChallengedCrawler, error) {
	rows, err := r.pool.Query(ctx, crawlerCheckedApps+`
		SELECT a.id::text, d.crawler, d.n, d.last_at
		FROM checked a
		CROSS JOIN LATERAL (
			SELECT CASE WHEN w.user_agent ILIKE '%googlebot%' THEN 'Googlebot' ELSE 'Bingbot' END AS crawler,
				COUNT(*) AS n, MAX(w.recorded_at) AS last_at
			FROM waf_decisions w
			JOIN agents ag ON ag.id = w.agent_id AND ag.project_id = a.project_id
			WHERE w.app_id = a.id AND w.recorded_at > NOW() - INTERVAL '24 hours'
			  AND w.user_agent ~* 'googlebot|bingbot' AND w.categories @> '{CrawlerAddress}'
			GROUP BY 1) d`, appIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ChallengedCrawler
	for rows.Next() {
		var c domain.ChallengedCrawler
		if err := rows.Scan(&c.AppID, &c.Crawler, &c.Requests, &c.Last); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
