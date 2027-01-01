package repository

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// The bad bot protection of an application, read from the decisions its agent reported.

// botRows selects the requests the score or the check has something to say about. The partial index
// waf_decisions_bot_app_recorded_at holds them and the good bot requests; a query names them in these words
// to use it.
const botRows = `(d.bot_score >= 50 OR d.bot_signs LIKE '%check.%')`

// botHundred is the score an app refuses at. bot_score holds the points that count, not those of a sign that
// only records.
const botHundred = `d.bot_score >= 100`

// The numbers of the bot card, each as a condition on a decision. A number and the list it opens use
// the same text, in queries whose $1 is the app.
const (
	// Where the app blocks, what the score or the check refused; else what would be refused.
	botBlocked = `CASE WHEN (SELECT app.proxy_config->>'bot_block' FROM apps app WHERE app.id = $1) = 'true'
		THEN ` + botRefused403 + ` ELSE ` + botHundred + ` END`
	// 100 points that went through, whatever the app says today: its route may only detect.
	botWouldBeBlocked = botHundred + ` AND d.action NOT IN ('block', 'challenge')`
	botChecked        = `d.action = 'challenge' AND d.bot_score >= 50`
	botRefusedByCheck = `'` + checkRefused + `' = ANY (string_to_array(d.bot_signs, ','))`
	botNotShown       = `'check.not_shown' = ANY (string_to_array(d.bot_signs, ','))`
)

// checkRefused is the item of bot_signs that says the check refused the visitor, or would have. The other
// check.<name> items are what the check saw, also of a visitor it let pass.
const checkRefused = "check.refused"

var botKinds = map[string]string{
	"blocked":          botBlocked,
	"would_be_blocked": botWouldBeBlocked,
	"checked":          botChecked,
	"refused_by_check": botRefusedByCheck,
	"not_shown":        botNotShown,
}

// botPointKinds are the numbers that points make: they are split, and their lists filtered, by the signs that
// had points, so that a sign that only records is no reason.
var botPointKinds = map[string]bool{"blocked": true, "would_be_blocked": true, "checked": true}

// ValidBotKind reports whether kind names a number of the bot card.
func ValidBotKind(kind string) bool { return botKinds[kind] != "" }

// botWouldRefuse is true when the score or the check is against a request, refused or not.
const botWouldRefuse = `COALESCE(` + botHundred + ` OR ` + botRefusedByCheck + `, false)`

// botRefused403 is true for a request the score or the check answered with 403. The agent reports those with
// the method "bot"; a rule or an engine that blocks the same request has a method of its own.
const botRefused403 = `(d.action = 'block' AND d.analyze_method = 'bot' AND ` + botWouldRefuse + `)`

// botRefused is true for a request the score or the check did not let through: their 403, or the check page
// in place of the answer.
const botRefused = `COALESCE(` + botRefused403 + `
	OR d.action = 'challenge' AND (d.bot_score >= 50 OR ` + botRefusedByCheck + `), false)`

// ofProject limits d to the agents of the project in $2. ANY over an array, not a join: see summarizeApp.
const ofProject = `d.agent_id = ANY (ARRAY(SELECT a.id FROM agents a WHERE a.project_id = $2 AND a.deleted_at IS NULL))`

// DecisionsByRequestID returns the newest decision of the project that carries the request ID, if any. An ID
// is on one request, so the first match ends the search and a recent one does not read the older chunks.
func (r *WAFRepo) DecisionsByRequestID(ctx context.Context, projectID, requestID string) ([]WAFDecisionRow, error) {
	rows, err := r.pool.Query(ctx, `SELECT `+appDecisionColumns+`
		FROM waf_decisions d
		WHERE d.request_id = $1 AND `+ofProject+`
		ORDER BY d.recorded_at DESC, d.id DESC LIMIT 1`, requestID, projectID)
	if err != nil {
		return nil, err
	}
	return scanAppDecisions(rows, 1)
}

// goodBotNameMax bounds the good bot names GoodBotsSeen returns; a policy holds at most 100 entries.
const goodBotNameMax = 200

// GoodBotsSeen returns, by good bot name, the time of the newest decision since from that carries it: of
// the app, or of the whole project when appID is "".
func (r *WAFRepo) GoodBotsSeen(ctx context.Context, projectID, appID string, from time.Time) (map[string]time.Time, error) {
	// Two texts, not one with an OR: a generic plan of the OR would not use the index by app.
	where, args := ofProject, []any{from, projectID, goodBotNameMax}
	if appID != "" {
		where, args = where+` AND d.app_id = $4`, append(args, appID)
	}
	rows, err := r.pool.Query(ctx, `
		SELECT d.good_bot, max(d.recorded_at)
		FROM waf_decisions d
		WHERE d.good_bot IS NOT NULL AND d.recorded_at >= $1 AND `+where+`
		GROUP BY 1 ORDER BY 2 DESC LIMIT $3`, args...)
	return timeByName(rows, err)
}

// GoodBotListsFetched returns, by list ID, when the addresses of a ready good bot list were last fetched.
func (r *WAFRepo) GoodBotListsFetched(ctx context.Context) (map[string]time.Time, error) {
	rows, err := r.pool.Query(ctx, `SELECT list_id, fetched_at FROM good_bot_ranges WHERE fetched_at IS NOT NULL`)
	return timeByName(rows, err)
}

func timeByName(rows pgx.Rows, err error) (map[string]time.Time, error) {
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	var name string
	var at time.Time
	_, err = pgx.ForEachRow(rows, []any{&name, &at}, func() error {
		out[name] = at
		return nil
	})
	return out, err
}

// BotCount is a number of the bot card, with how much of it is from signed in visitors.
type BotCount struct {
	Total    int64 `json:"total"`
	SignedIn int64 `json:"signed_in"`
}

func (c *BotCount) add(n int64, signedIn bool) {
	c.Total += n
	if signedIn {
		c.SignedIn += n
	}
}

// BotSignCount is the part of a number whose requests have the sign.
type BotSignCount struct {
	Sign string `json:"sign"`
	BotCount
}

// BotNumber is one number of the bot card and its split by sign. A request with two signs is in both.
type BotNumber struct {
	BotCount
	Signs []BotSignCount `json:"signs"`
}

// BotNumbers are the numbers of the bot card.
type BotNumbers struct {
	// Blocked: with bot_block true, what the score or the check refused; else 100 points or more.
	Blocked BotNumber `json:"blocked"`
	// WouldBeBlocked: 100 points or more that went through, neither blocked nor answered with the check,
	// whatever the switch says.
	WouldBeBlocked BotNumber `json:"would_be_blocked"`
	// Checked: answered with the check because of 50 points or more.
	Checked BotNumber `json:"checked"`
	// RefusedByCheck: the check refused the client, or would have.
	RefusedByCheck BotNumber `json:"refused_by_check"`
	// NotShown: the score asked for the check, and the request could not show it.
	NotShown BotNumber `json:"not_shown"`
}

// BotNumbers counts the decisions of an app since from.
func (r *WAFRepo) BotNumbers(ctx context.Context, projectID, appID string, from time.Time) (BotNumbers, error) {
	var out BotNumbers
	rows, err := r.pool.Query(ctx, `
		SELECT COALESCE(`+botBlocked+`, false), COALESCE(`+botWouldBeBlocked+`, false), COALESCE(`+botChecked+`, false),
		       COALESCE(`+botRefusedByCheck+`, false), COALESCE(`+botNotShown+`, false),
		       COALESCE(d.bot_signs, ''), COALESCE(d.signed_in, false), count(*)
		FROM waf_decisions d
		WHERE d.app_id = $1 AND `+ofProject+` AND d.recorded_at >= $3 AND `+botRows+`
		GROUP BY 1, 2, 3, 4, 5, 6, 7`, appID, projectID, from)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	// In the order of the columns.
	kinds := [5]string{"blocked", "would_be_blocked", "checked", "refused_by_check", "not_shown"}
	numbers := [5]*BotNumber{&out.Blocked, &out.WouldBeBlocked, &out.Checked, &out.RefusedByCheck, &out.NotShown}
	signs := [5]map[string]*BotCount{{}, {}, {}, {}, {}}
	for rows.Next() {
		var is [5]bool
		var text string
		var signedIn bool
		var n int64
		if err := rows.Scan(&is[0], &is[1], &is[2], &is[3], &is[4], &text, &signedIn, &n); err != nil {
			return out, err
		}
		all, _ := domain.BotSigns(text)
		counted := domain.CountedBotSigns(text)
		slices.Sort(all)
		slices.Sort(counted)
		all, counted = slices.Compact(all), slices.Compact(counted)
		for i, number := range numbers {
			if !is[i] {
				continue
			}
			number.add(n, signedIn)
			names := all
			if botPointKinds[kinds[i]] {
				names = counted
			}
			for _, name := range names {
				// The verdict, not something the check saw.
				if name == checkRefused {
					continue
				}
				if signs[i][name] == nil {
					signs[i][name] = &BotCount{}
				}
				signs[i][name].add(n, signedIn)
			}
		}
	}
	for i, number := range numbers {
		number.Signs = []BotSignCount{}
		for name, count := range signs[i] {
			number.Signs = append(number.Signs, BotSignCount{Sign: name, BotCount: *count})
		}
		slices.SortFunc(number.Signs, func(a, b BotSignCount) int {
			return cmp.Or(cmp.Compare(b.Total, a.Total), cmp.Compare(a.Sign, b.Sign))
		})
	}
	return out, rows.Err()
}

// BotProgram is a client the score counted against as a program, or is or was about to refuse: a User-Agent
// at an address.
type BotProgram struct {
	UserAgent string `json:"user_agent"`
	Address   string `json:"address"`
	// Tool is the program its TLS handshake belongs to, "" when the score did not name one.
	Tool string `json:"tool"`
	// Method, Path and Signs are those of the request BotPrograms names.
	Method string `json:"method"`
	Path   string `json:"path"`
	Signs  string `json:"signs"`
	// GoodBot names the good bot entry that matched it, "" when none did.
	GoodBot string `json:"good_bot"`
	// SearchEngine is the search engine its User-Agent names, "" for none.
	SearchEngine string `json:"search_engine"`
	Refused      bool   `json:"refused"`
	// WouldBeRefused: it had 100 points or failed the check, and was not refused, as where the score only
	// records.
	WouldBeRefused bool `json:"would_be_refused"`
	// New: refused, and no member has looked at it.
	New      bool      `json:"new"`
	LastSeen time.Time `json:"last_seen"`
}

// Key is what the notice remembers of the program.
func (p BotProgram) Key() string { return domain.BotProgramKey(p.UserAgent, p.Address, p.Signs) }

// botProgramMax bounds the program list. It is above botNoticeSample, so that looking at the card covers
// every program a notice counts.
const botProgramMax = 1000

// BotPrograms returns the programs of an app since from: the refused ones first, then those that would be,
// each group latest first. Refused, WouldBeRefused and GoodBot are those of the latest request of the program
// that has 50 points, a check sign or a good bot, so that one added as a good bot is no longer shown as
// refused. The other fields
// describe its latest refused request, else the latest the score or the check was against, else the latest
// that put it on the list.
func (r *WAFRepo) BotPrograms(ctx context.Context, projectID, appID string, from time.Time) ([]BotProgram, error) {
	// The rows are those of the partial index; listed are the ones that make a client a program of the card.
	const listed = `COALESCE(` + botRows + ` AND (` + botRefused + ` OR ` + botWouldRefuse + `
		OR d.bot_signs LIKE '%id.%' OR d.bot_signs LIKE '%tls.tool%'), false)`
	rows, err := r.pool.Query(ctx, `
		SELECT user_agent, remote_addr, method, uri, bot_signs, good_bot, last_seen, refused, would_be_refused FROM (
			SELECT DISTINCT ON (1, 2) COALESCE(d.user_agent, '') AS user_agent, COALESCE(d.remote_addr, '') AS remote_addr,
			       COALESCE(d.method, '') AS method, COALESCE(d.uri, '') AS uri, COALESCE(d.bot_signs, '') AS bot_signs,
			       first_value(COALESCE(d.good_bot, '')) OVER latest AS good_bot,
			       first_value(`+botRefused+`) OVER latest AS refused,
			       first_value(`+botWouldRefuse+` AND NOT `+botRefused+`) OVER latest AS would_be_refused,
			       max(d.recorded_at) OVER client AS last_seen,
			       bool_or(`+listed+`) OVER client AS listed
			FROM waf_decisions d
			WHERE d.app_id = $1 AND `+ofProject+` AND d.recorded_at >= $3 AND (`+botRows+` OR d.good_bot IS NOT NULL)
			WINDOW client AS (PARTITION BY COALESCE(d.user_agent, ''), COALESCE(d.remote_addr, '')),
			       latest AS (client ORDER BY d.recorded_at DESC, d.id DESC)
			ORDER BY 1, 2, `+botRefused+` DESC, `+botWouldRefuse+` DESC, `+listed+` DESC, d.recorded_at DESC) program
		WHERE listed
		ORDER BY refused DESC, would_be_refused DESC, last_seen DESC LIMIT $4`, appID, projectID, from, botProgramMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BotProgram{}
	for rows.Next() {
		var p BotProgram
		var uri string
		if err := rows.Scan(&p.UserAgent, &p.Address, &p.Method, &uri, &p.Signs, &p.GoodBot, &p.LastSeen, &p.Refused, &p.WouldBeRefused); err != nil {
			return nil, err
		}
		p.Path, _, _ = strings.Cut(uri, "?")
		_, p.Tool = domain.BotSigns(p.Signs)
		p.SearchEngine = domain.SearchEngine(p.UserAgent, p.Signs)
		out = append(out, p)
	}
	return out, rows.Err()
}

// botNoticeSample bounds the refused programs of one app that the application list looks at.
const botNoticeSample = 500

// botRefusedProgram is a refused program as the notice counts it. Signs holds id.false_bot or nothing: that
// sign decides whether the User-Agent names a search engine.
type botRefusedProgram struct{ App, UserAgent, Address, Signs string }

// refusedPrograms returns the latest limit refused programs of the last week of each app. One pass serves
// every app: the week is mostly in compressed chunks, which a query for each app would read once each.
func (r *WAFRepo) refusedPrograms(ctx context.Context, appIDs []string, limit int) ([]botRefusedProgram, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT app_id::text, user_agent, remote_addr, false_bot FROM (
			SELECT d.app_id, COALESCE(d.user_agent, '') AS user_agent, COALESCE(d.remote_addr, '') AS remote_addr,
			       CASE WHEN d.bot_signs LIKE '%id.false_bot%' THEN 'id.false_bot' ELSE '' END AS false_bot,
			       row_number() OVER (PARTITION BY d.app_id ORDER BY max(d.recorded_at) DESC) AS n
			FROM waf_decisions d
			WHERE d.app_id = ANY($1::uuid[])
			  AND d.agent_id = ANY (ARRAY(SELECT ag.id FROM agents ag WHERE ag.deleted_at IS NULL
			        AND ag.project_id IN (SELECT p.project_id FROM apps p WHERE p.id = ANY($1::uuid[]))))
			  AND d.recorded_at > NOW() - INTERVAL '7 days' AND `+botRows+` AND `+botRefused+`
			GROUP BY 1, 2, 3, 4) latest
		WHERE n <= $2`, appIDs, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[botRefusedProgram])
}

// BotRefusedKeys returns the keys of the refused programs of an app that its notice can count, looked at or
// not, each once.
func (r *WAFRepo) BotRefusedKeys(ctx context.Context, appID string) ([]string, error) {
	refused, err := r.refusedPrograms(ctx, []string{appID}, botProgramMax)
	keys := make([]string, len(refused))
	for i, p := range refused {
		keys[i] = domain.BotProgramKey(p.UserAgent, p.Address, p.Signs)
	}
	slices.Sort(keys)
	return slices.Compact(keys), err
}

// BotNotices returns, by app, how many refused programs of the last week no member has looked at, and the
// refused search engines among them.
func (r *WAFRepo) BotNotices(ctx context.Context, appIDs []string) (programs map[string]int, engines map[string][]string, err error) {
	programs, engines = map[string]int{}, map[string][]string{}
	if len(appIDs) == 0 {
		return programs, engines, nil
	}
	refused, err := r.refusedPrograms(ctx, appIDs, botNoticeSample)
	if err != nil || len(refused) == 0 {
		return programs, engines, err
	}
	// Read apart from the rows: the list of an app is long.
	var looked map[string][]string
	if err := r.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_object_agg(id, bot_programs_seen) FILTER (WHERE bot_programs_seen IS NOT NULL), '{}')
		FROM apps WHERE id = ANY($1::uuid[])`, appIDs).Scan(&looked); err != nil {
		return nil, nil, err
	}
	// Keyed by the app ID, which has a fixed length, and the program.
	seen := map[string]bool{}
	for app, keys := range looked {
		for _, key := range keys {
			seen[app+key] = true
		}
	}
	for _, p := range refused {
		key := p.App + domain.BotProgramKey(p.UserAgent, p.Address, p.Signs)
		if seen[key] {
			continue
		}
		seen[key] = true
		if engine := domain.SearchEngine(p.UserAgent, p.Signs); engine != "" {
			engines[p.App] = append(engines[p.App], engine)
		} else {
			programs[p.App]++
		}
	}
	for _, names := range engines {
		slices.Sort(names)
	}
	return programs, engines, nil
}

// botSeenMax bounds apps.bot_programs_seen; the oldest entry goes first.
const botSeenMax = botProgramMax

// BotProgramsSeen returns the keys of the refused programs a member of the project has looked at.
func (r *WAFRepo) BotProgramsSeen(ctx context.Context, projectID, appID string) (map[string]bool, error) {
	var keys []string
	if err := r.pool.QueryRow(ctx, `SELECT COALESCE(bot_programs_seen, '[]') FROM apps WHERE id = $1 AND project_id = $2`,
		appID, projectID).Scan(&keys); err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(keys))
	for _, key := range keys {
		out[key] = true
	}
	return out, nil
}

// MarkBotProgramsSeen adds keys to the programs a member has looked at.
func (r *WAFRepo) MarkBotProgramsSeen(ctx context.Context, projectID, appID string, keys []string) error {
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var stored []string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(bot_programs_seen, '[]') FROM apps WHERE id = $1 AND project_id = $2 FOR UPDATE`,
			appID, projectID).Scan(&stored); err != nil {
			return err
		}
		have := make(map[string]bool, len(stored))
		for _, key := range stored {
			have[key] = true
		}
		for _, key := range keys {
			if !have[key] {
				have[key] = true
				stored = append(stored, key)
			}
		}
		stored = stored[max(len(stored)-botSeenMax, 0):]
		raw, err := json.Marshal(stored)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE apps SET bot_programs_seen = $3::jsonb WHERE id = $1 AND project_id = $2`, appID, projectID, string(raw))
		return err
	})
}

// BotState is what the bot card says about the settings of an app.
type BotState struct {
	// Challenge is the challenge section in force, nil when there is none.
	Challenge []byte
	// PathExceptions is the path_exceptions list in force, nil when there is none.
	PathExceptions []byte
	// AgentBotScore: whether the agent of the app scores requests; nil when unknown or without an agent.
	AgentBotScore *bool
	// GoodBots is the bot_protection.good_bots list in force, nil when there is none.
	GoodBots []byte
}

// BotState reads the settings of an app of the project that the bot card shows. As on the agent, an app
// without rules of its own takes those of the project, and one without a challenge section takes the
// project's.
func (r *WAFRepo) BotState(ctx context.Context, projectID, appID string) (BotState, error) {
	var s BotState
	err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(ac.rules_json->'challenge', pc.rules_json->'challenge'),
		       CASE WHEN ac.rules_json IS NULL OR ac.rules_json IN ('{}', '[]', 'null')
		            THEN pc.rules_json->'path_exceptions' ELSE ac.rules_json->'path_exceptions' END,
		       CASE WHEN ac.rules_json IS NULL OR ac.rules_json IN ('{}', '[]', 'null')
		            THEN pc.rules_json->'bot_protection'->'good_bots' ELSE ac.rules_json->'bot_protection'->'good_bots' END,
		       (SELECT ag.bot_score FROM waf_agent_apps aa JOIN agents ag ON ag.id = aa.agent_id AND ag.deleted_at IS NULL
		         WHERE aa.app_id = a.id AND aa.enabled LIMIT 1)
		FROM apps a
		LEFT JOIN app_configs ac ON ac.app_id = a.id
		LEFT JOIN project_configs pc ON pc.project_id = a.project_id
		WHERE a.id = $1 AND a.project_id = $2`, appID, projectID).Scan(&s.Challenge, &s.PathExceptions, &s.GoodBots, &s.AgentBotScore)
	return s, err
}

// bumpAppBundle raises the bundle generation of every agent that serves the app.
func bumpAppBundle(ctx context.Context, q dbtx, appID string) error {
	_, err := q.Exec(ctx, `INSERT INTO waf_agent_bundles (agent_id, generation, updated_at)
		SELECT agent_id, 1, NOW() FROM waf_agent_apps WHERE app_id = $1 AND enabled
		ORDER BY agent_id -- rows of more than one agent are always locked in the same order
		ON CONFLICT (agent_id) DO UPDATE SET generation = waf_agent_bundles.generation + 1, updated_at = NOW()`, appID)
	return err
}

// proxyObject is apps.proxy_config as an object: an old row may hold a JSON null.
const proxyObject = `COALESCE(NULLIF(proxy_config, 'null'), '{}')`

// SetBotBlock writes proxy_config.bot_block of an app of the project; nil removes the key, so that the
// score only records.
func (r *WAFRepo) SetBotBlock(ctx context.Context, projectID, appID string, block *bool) error {
	return admitted(ctx, r.pool, r.gate, projectID, appID, func(tx pgx.Tx) error {
		return writeBotBlock(ctx, tx, projectID, appID, block)
	})
}

func writeBotBlock(ctx context.Context, tx pgx.Tx, projectID, appID string, block *bool) error {
	tag, err := tx.Exec(ctx, `UPDATE apps SET updated_at = NOW(), proxy_config = CASE WHEN $3::boolean IS NULL
		THEN `+proxyObject+` - 'bot_block' ELSE jsonb_set(`+proxyObject+`, '{bot_block}', to_jsonb($3::boolean)) END
		WHERE id = $1 AND project_id = $2`, appID, projectID, block)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return bumpAppBundle(ctx, tx, appID)
}

// SearchEngineSave is what BlockBotsWithSearchEngines changed in the policy.
type SearchEngineSave struct {
	Added []string
	// OfProject: the policy of the project was saved, the app having no rules of its own.
	OfProject bool
	Rules     []byte // the saved document
}

// BlockBotsWithSearchEngines sets proxy_config.bot_block true and, in the same transaction, adds the search
// engines that the policy of the app does not name to the policy the agent reads for it: the app's own rules
// where it has any, else the project's. engine.ErrGoodBotsFull changes nothing.
func (r *WAFRepo) BlockBotsWithSearchEngines(ctx context.Context, projectID, appID, actor string, sensitivity int) (SearchEngineSave, error) {
	var out SearchEngineSave
	leave, err := enterNestedTx(ctx) // it waits for the rows of the project and the application
	if err != nil {
		return out, err
	}
	defer leave()
	err = pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		// The project before the app, as every save of a policy takes them.
		var projectRevision, appRevision int64
		if err := tx.QueryRow(ctx, `SELECT waf_config_revision FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&projectRevision); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT waf_config_revision FROM apps WHERE id = $1 AND project_id = $2 FOR UPDATE`,
			appID, projectID).Scan(&appRevision); err != nil {
			return err
		}
		var own, inherited []byte
		if err := tx.QueryRow(ctx, `
			SELECT CASE WHEN ac.rules_json NOT IN ('{}', '[]', 'null') THEN ac.rules_json END, pc.rules_json
			FROM apps a
			LEFT JOIN app_configs ac ON ac.app_id = a.id
			LEFT JOIN project_configs pc ON pc.project_id = a.project_id
			WHERE a.id = $1`, appID).Scan(&own, &inherited); err != nil {
			return err
		}
		rules := own
		if rules == nil {
			rules, out.OfProject = inherited, true
		}
		if rules == nil {
			rules = engine.DefaultRulesJSON()
		}
		if out.Rules, out.Added, err = engine.AddSearchEngines(rules); err != nil {
			return err
		}
		switch {
		case len(out.Added) == 0:
		case out.OfProject:
			if _, err = saveConfigRevision(ctx, tx, projectID, actor, projectRevision, out.Rules, sensitivity, nil); err == nil {
				// The Config tab of this app shows the project's policy, so one opened before must not save.
				_, err = tx.Exec(ctx, `UPDATE apps SET waf_config_revision = waf_config_revision + 1 WHERE id = $1`, appID)
			}
		default:
			_, err = saveAppConfigRevision(ctx, tx, projectID, appID, actor, appRevision, out.Rules, sensitivity, nil)
		}
		if err != nil {
			return err
		}
		block := true
		if err := writeBotBlock(ctx, tx, projectID, appID, &block); err != nil {
			return err
		}
		changed := appID
		if out.OfProject && len(out.Added) > 0 {
			changed = "" // the policy of the project reaches every application
		}
		return r.gate.admit(ctx, tx, projectID, changed)
	})
	return out, err
}

// EndBotExempt takes the entry of network out of proxy_config.bot_exempt of an app of the project, in one
// statement, so that a visitor let in at the same time stays. pgx.ErrNoRows when there is no such entry.
func (r *WAFRepo) EndBotExempt(ctx context.Context, projectID, appID, network string) error {
	err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE apps SET updated_at = NOW(), proxy_config = jsonb_set(proxy_config, '{bot_exempt}',
				COALESCE((SELECT jsonb_agg(e) FROM jsonb_array_elements(proxy_config->'bot_exempt') e WHERE e->>'network' <> $3), '[]'))
			WHERE id = $1 AND project_id = $2 AND proxy_config->'bot_exempt' @> jsonb_build_array(jsonb_build_object('network', $3::text))`,
			appID, projectID, network)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return bumpAppBundle(ctx, tx, appID)
	})
	if err == nil {
		r.gate.warnApp(ctx, projectID, appID)
	}
	return err
}

// ErrNoClientAddress: the decision holds no address that could be let in.
var ErrNoClientAddress = errors.New("the decision has no client address")

// LetVisitorIn stores the verdict on a decision and lets its client address past the bot score for
// domain.BotExemptFor, in one transaction. It returns the stored verdict, the new entry and the list.
func (r *WAFRepo) LetVisitorIn(ctx context.Context, verdict domain.WAFDecisionFeedback, now time.Time) (
	stored *domain.WAFDecisionFeedback, added domain.BotExempt, list []domain.BotExempt, err error) {
	leave, err := enterNestedTx(ctx)
	if err != nil {
		return nil, added, nil, err
	}
	defer leave()
	err = pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if stored, err = insertDecisionFeedback(ctx, tx, verdict); err != nil {
			return err
		}
		var remote string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(remote_addr, '') FROM waf_decisions WHERE id = $1 AND recorded_at = $2`,
			verdict.DecisionID, verdict.DecisionRecordedAt).Scan(&remote); err != nil {
			return err
		}
		if host, _, err := net.SplitHostPort(remote); err == nil {
			remote = host
		}
		addr, perr := netip.ParseAddr(remote)
		if perr != nil {
			return ErrNoClientAddress
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT proxy_config->'bot_exempt' FROM apps WHERE id = $1 AND project_id = $2 FOR UPDATE`,
			verdict.AppID, verdict.ProjectID).Scan(&raw); err != nil {
			return err
		}
		var before []domain.BotExempt
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &before); err != nil {
				return err
			}
		}
		list, added = domain.AddBotExempt(before, addr, now)
		out, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE apps SET updated_at = NOW(), proxy_config = jsonb_set(`+proxyObject+`, '{bot_exempt}', $3::jsonb)
			WHERE id = $1 AND project_id = $2`, verdict.AppID, verdict.ProjectID, string(out)); err != nil {
			return err
		}
		if err := bumpAppBundle(ctx, tx, verdict.AppID); err != nil {
			return err
		}
		return r.gate.admit(ctx, tx, verdict.ProjectID, verdict.AppID)
	})
	return stored, added, list, err
}
