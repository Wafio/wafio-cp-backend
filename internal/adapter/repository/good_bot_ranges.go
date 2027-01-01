package repository

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// goodBotLockKey is the advisory lock of the good bot list fetch.
const goodBotLockKey int64 = 0x7761_6669_6f67_6272 // "wafiogbr"

// TryGoodBotLock lets one control plane at a time fetch the lists.
func (r *WAFRepo) TryGoodBotLock(ctx context.Context) (func(), bool, error) {
	return tryAdvisoryLock(ctx, r.pool, goodBotLockKey)
}

// KnownGoodBots returns the ready lists that a project or application policy names.
func (r *WAFRepo) KnownGoodBots(ctx context.Context) ([]string, error) {
	return r.textColumn(ctx, `
		SELECT DISTINCT e->>'known'
		FROM (SELECT rules_json->'bot_protection'->'good_bots' AS list FROM project_configs
		      UNION ALL
		      SELECT rules_json->'bot_protection'->'good_bots' FROM app_configs) c,
		     jsonb_array_elements(CASE jsonb_typeof(c.list) WHEN 'array' THEN c.list ELSE '[]'::jsonb END) e
		WHERE e->>'known' <> ''`)
}

// DueGoodBotLists returns those of ids that were not tried within age, or within retry when they were
// never fetched. A try stamped later than now is from a clock that was set back and does not count.
func (r *WAFRepo) DueGoodBotLists(ctx context.Context, ids []string, age, retry time.Duration) ([]string, error) {
	return r.textColumn(ctx, `
		SELECT i.id FROM unnest($1::text[]) AS i(id)
		LEFT JOIN good_bot_ranges g ON g.list_id = i.id
		WHERE g.checked_at IS NULL OR g.checked_at > NOW() OR g.checked_at <= NOW() - make_interval(secs =>
		      CASE WHEN g.fetched_at IS NULL THEN $3::float8 ELSE $2::float8 END)
		ORDER BY i.id`, ids, age.Seconds(), retry.Seconds())
}

func (r *WAFRepo) textColumn(ctx context.Context, sql string, args ...any) ([]string, error) {
	rows, err := r.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// FreshGoodBotCount returns how many prefixes the stored list holds when it was fetched within age, else 0.
func (r *WAFRepo) FreshGoodBotCount(ctx context.Context, id string, age time.Duration) (n int, err error) {
	err = r.pool.QueryRow(ctx, `
		SELECT COALESCE((SELECT cardinality(prefixes) FROM good_bot_ranges
		                 WHERE list_id = $1 AND fetched_at > NOW() - make_interval(secs => $2)), 0)`,
		id, age.Seconds()).Scan(&n)
	return n, err
}

// SaveGoodBotRanges stores a fetched list and reports whether it differs from the stored one. The bundles
// of the agents that use a list that differs are raised in the same transaction.
func (r *WAFRepo) SaveGoodBotRanges(ctx context.Context, id string, prefixes []string) (changed bool, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := tx.QueryRow(ctx, `
		INSERT INTO good_bot_ranges AS g (list_id, prefixes, changed_at, fetched_at, checked_at)
		VALUES ($1, $2, NOW(), NOW(), NOW())
		ON CONFLICT (list_id) DO UPDATE SET
		    prefixes = EXCLUDED.prefixes,
		    changed_at = CASE WHEN g.prefixes = EXCLUDED.prefixes THEN g.changed_at ELSE NOW() END,
		    fetched_at = NOW(), checked_at = NOW(), last_error = ''
		RETURNING changed_at = checked_at`, id, prefixes).Scan(&changed); err != nil {
		return false, err
	}
	if changed {
		if err := bumpGoodBotBundles(ctx, tx, []string{id}); err != nil {
			return false, err
		}
	}
	return changed, tx.Commit(ctx)
}

// SaveGoodBotError notes a failed fetch and keeps the stored list. It returns when that was fetched, nil
// when it never was, and the error noted before.
func (r *WAFRepo) SaveGoodBotError(ctx context.Context, id, message string) (fetched *time.Time, before string, err error) {
	err = r.pool.QueryRow(ctx, `
		WITH previous AS (SELECT last_error FROM good_bot_ranges WHERE list_id = $1)
		INSERT INTO good_bot_ranges (list_id, checked_at, last_error) VALUES ($1, NOW(), $2)
		ON CONFLICT (list_id) DO UPDATE SET checked_at = NOW(), last_error = EXCLUDED.last_error
		RETURNING fetched_at, COALESCE((SELECT last_error FROM previous), '')`, id, message).Scan(&fetched, &before)
	return fetched, before, err
}

// MarkStaleGoodBotLists marks the lists whose last fetch is older than after and unmarks those fetched
// since. The bundles of the agents that use a list it turned either way are raised with it.
func (r *WAFRepo) MarkStaleGoodBotLists(ctx context.Context, after time.Duration) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	rows, err := tx.Query(ctx, `
		UPDATE good_bot_ranges SET stale = NOT stale, changed_at = NOW()
		WHERE stale <> COALESCE(fetched_at <= NOW() - make_interval(secs => $1), FALSE)
		RETURNING list_id`, after.Seconds())
	if err != nil {
		return err
	}
	turned, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(turned) == 0 {
		return err
	}
	if err := bumpGoodBotBundles(ctx, tx, turned); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GoodBotRanges returns the stored prefixes of those of ids that have some, and which of these are
// marked stale.
func (r *WAFRepo) GoodBotRanges(ctx context.Context, ids []string) (ranges map[string][]string, stale []string, err error) {
	rows, err := bundleReader(ctx, r.pool).Query(ctx, `
		SELECT list_id, prefixes, stale FROM good_bot_ranges
		WHERE list_id = ANY($1) AND cardinality(prefixes) > 0 ORDER BY list_id`, ids)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	ranges = map[string][]string{}
	for rows.Next() {
		var id string
		var prefixes []string
		var old bool
		if err := rows.Scan(&id, &prefixes, &old); err != nil {
			return nil, nil, err
		}
		ranges[id] = prefixes
		if old {
			stale = append(stale, id)
		}
	}
	return ranges, stale, rows.Err()
}

// GoodBotListChanges returns when each stored list last changed or turned stale or fresh.
func (r *WAFRepo) GoodBotListChanges(ctx context.Context) (map[string]time.Time, error) {
	rows, err := r.pool.Query(ctx, `SELECT list_id, changed_at FROM good_bot_ranges WHERE changed_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// GoodBotProjects returns the projects whose policy, or that of one of their applications, names one of
// the lists.
func (r *WAFRepo) GoodBotProjects(ctx context.Context, ids []string) ([]string, error) {
	return r.textColumn(ctx, `
		WITH named AS (SELECT jsonb_build_array(jsonb_build_object('known', id)) AS entry FROM unnest($1::text[]) AS id)
		SELECT c.project_id::text FROM project_configs c, named n
		WHERE c.rules_json->'bot_protection'->'good_bots' @> n.entry
		UNION
		SELECT a.project_id::text FROM app_configs c JOIN apps a ON a.id = c.app_id, named n
		WHERE c.rules_json->'bot_protection'->'good_bots' @> n.entry`, ids)
}

// bumpGoodBotBundles raises the bundle of every WAF agent whose project policy, or the policy of an
// application it serves, names one of the lists.
func bumpGoodBotBundles(ctx context.Context, q dbtx, ids []string) error {
	_, err := q.Exec(ctx, `
		WITH named AS (SELECT jsonb_build_array(jsonb_build_object('known', id)) AS entry FROM unnest($1::text[]) AS id)
		INSERT INTO waf_agent_bundles (agent_id, generation, updated_at)
		SELECT a.id, 1, NOW() FROM agents a
		WHERE a.kind = 'waf' AND a.deleted_at IS NULL AND (
		    EXISTS (SELECT 1 FROM project_configs c, named n
		            WHERE c.project_id = a.project_id AND c.rules_json->'bot_protection'->'good_bots' @> n.entry)
		    OR EXISTS (SELECT 1 FROM waf_agent_apps w JOIN app_configs c ON c.app_id = w.app_id, named n
		               WHERE w.agent_id = a.id AND w.enabled AND c.rules_json->'bot_protection'->'good_bots' @> n.entry))
		ORDER BY a.id
		ON CONFLICT (agent_id) DO UPDATE SET generation = waf_agent_bundles.generation + 1, updated_at = NOW()`, ids)
	return err
}
