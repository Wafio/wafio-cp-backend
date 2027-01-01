package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// botApp is an application served by one agent.
func botApp(t *testing.T) (f *tlsDB, agentID, appID string) {
	f = newTLSDB(t)
	agentID, appID = f.agent(nil), f.app("bots", "", 0)
	f.assign(agentID, appID)
	return f, agentID, appID
}

// decide stores one decision of the app. Each call is its own insert, so each row is later than the one
// before.
func (f *tlsDB) decide(agentID, appID string, d WAFDecision) {
	f.t.Helper()
	d.ProjectID, d.AgentID, d.AppID, d.EventTime = f.project, agentID, appID, time.Now()
	if d.RemoteAddr == "" {
		d.RemoteAddr = "192.0.2.1"
	}
	if err := f.repo.WAF.InsertDecisions(context.Background(), []WAFDecision{d}); err != nil {
		f.t.Fatal(err)
	}
}

func TestDBBotNumbersAndLists(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx, from := context.Background(), time.Now().Add(-time.Hour)
	// Refused at 100 points, signed in, two signs.
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 150, BotSigns: "hdr.hints,id.attack_tool:100,tls.tool:50:curl:t13d",
		UserAgent: "curl/8", Method: "GET", URI: "/a?x=1", RequestID: "REQUEST001", SignedIn: true})
	// Signs that only record come without points, so the same client passes and counts for nothing.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotSigns: "hdr.hints,tls.tool:0:curl:t13d", UserAgent: "curl/8", URI: "/later"})
	// The check page for 50 points.
	f.decide(agentID, appID, WAFDecision{Action: "challenge", BotScore: 50, BotSigns: "hdr.no_metadata:50", UserAgent: "Mozilla/5.0", RemoteAddr: "192.0.2.2"})
	// The check refused: a score below 50.
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 0, BotSigns: "check.sign_one,check.refused", UserAgent: "headless", RemoteAddr: "192.0.2.3"})
	// Could not show the check, and passed.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotScore: 60, BotSigns: "scan:60,check.not_shown", UserAgent: "old", RemoteAddr: "192.0.2.4"})
	// Nothing to say: below 50, the check page for everybody, and an accepted check.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotScore: 40, BotSigns: "volume:40", UserAgent: "quiet"})
	f.decide(agentID, appID, WAFDecision{Action: "challenge", UserAgent: "first visit"})
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotSigns: "ok.challenge", UserAgent: "passed"})
	// Passed, though the check saw something; and names that only begin like the two counted ones.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotSigns: "check.sign_two", UserAgent: "seen"})
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotSigns: "check.refused_later,check.not_shown_later", UserAgent: "alike"})

	got, err := f.repo.WAF.BotNumbers(ctx, f.project, appID, from)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(got)
	want := `{"blocked":{"total":1,"signed_in":1,"signs":[{"sign":"id.attack_tool","total":1,"signed_in":1},{"sign":"tls.tool","total":1,"signed_in":1}]},` +
		`"would_be_blocked":{"total":0,"signed_in":0,"signs":[]},` +
		`"checked":{"total":1,"signed_in":0,"signs":[{"sign":"hdr.no_metadata","total":1,"signed_in":0}]},` +
		`"refused_by_check":{"total":1,"signed_in":0,"signs":[{"sign":"check.sign_one","total":1,"signed_in":0}]},` +
		`"not_shown":{"total":1,"signed_in":0,"signs":[{"sign":"check.not_shown","total":1,"signed_in":0},{"sign":"scan","total":1,"signed_in":0}]}}`
	if string(raw) != want {
		t.Errorf("numbers:\n%s\nwant\n%s", raw, want)
	}

	// Each number opens a list of the same size.
	for kind, n := range map[string]int{"blocked": 1, "checked": 1, "refused_by_check": 1, "not_shown": 1} {
		page, err := f.repo.WAF.ListDecisionsForApp(ctx, f.project, appID, AppDecisionsFilter{Bot: kind, From: from, To: time.Now().Add(time.Hour), Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Rows) != n {
			t.Errorf("%s lists %d, want %d", kind, len(page.Rows), n)
		}
	}
	signedIn := false
	for name, filter := range map[string]AppDecisionsFilter{
		"sign":       {Sign: "tls.tool"},
		"sign whole": {Sign: "tls"},
		"signed out": {Bot: "checked", SignedIn: &signedIn},
		"request":    {RequestID: "REQUEST001"},
		// A sign without points is on two requests, and is no reason of a number.
		"recorded":            {Sign: "hdr.hints"},
		"recorded of blocked": {Bot: "blocked", Sign: "hdr.hints"},
		"counted of blocked":  {Bot: "blocked", Sign: "tls.tool"},
	} {
		filter.From, filter.To, filter.Limit = from, time.Now().Add(time.Hour), 50
		page, err := f.repo.WAF.ListDecisionsForApp(ctx, f.project, appID, filter)
		if err != nil {
			t.Fatal(err)
		}
		if n := map[string]int{"sign": 2, "sign whole": 0, "signed out": 1, "request": 1, "recorded": 2,
			"recorded of blocked": 0, "counted of blocked": 1}[name]; len(page.Rows) != n {
			t.Errorf("%s lists %d, want %d", name, len(page.Rows), n)
		}
	}

	programs, err := f.repo.WAF.BotPrograms(ctx, f.project, appID, from)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range programs {
		names = append(names, fmt.Sprintf("%s %v", p.UserAgent, p.Refused))
	}
	// Refused first, latest first; the signs of a request that could not show the check name no program.
	if want := []string{"headless true", "Mozilla/5.0 true", "curl/8 true"}; !slices.Equal(names, want) {
		t.Fatalf("programs %v, want %v", names, want)
	}
	curl := programs[2]
	if curl.Tool != "curl" || curl.Path != "/a" || curl.Method != "GET" || !curl.LastSeen.After(from) {
		t.Errorf("program %+v", curl)
	}

	// The list of one app does not find the request of another.
	page, err := f.repo.WAF.ListDecisionsForApp(ctx, f.project, f.app("other", "", 0), AppDecisionsFilter{RequestID: "REQUEST001", From: from, Limit: 50})
	if err != nil || len(page.Rows) != 0 {
		t.Fatalf("another app: %v %+v", err, page.Rows)
	}

	// The request ID finds the request inside its project only.
	rows, err := f.repo.WAF.DecisionsByRequestID(ctx, f.project, "REQUEST001")
	if err != nil || len(rows) != 1 || rows[0].BotScore != 150 || !rows[0].SignedIn || rows[0].RequestID != "REQUEST001" {
		t.Fatalf("by request ID: %v %+v", err, rows)
	}
	other := f.second()
	if rows, err := f.repo.WAF.DecisionsByRequestID(ctx, other.project, "REQUEST001"); err != nil || len(rows) != 0 {
		t.Fatalf("another project: %v %+v", err, rows)
	}
	if got, err := f.repo.WAF.BotNumbers(ctx, other.project, appID, from); err != nil || got.Blocked.Total != 0 {
		t.Fatalf("another project counts %v %+v", err, got.Blocked)
	}
	recent, err := f.repo.WAF.ListDecisionsForProject(ctx, f.project, "block", 10)
	if err != nil || len(recent) != 2 || recent[1].BotSigns != "hdr.hints,id.attack_tool:100,tls.tool:50:curl:t13d" || recent[1].BotScore != 150 {
		t.Fatalf("recent: %v %+v", err, recent)
	}
}

// Where the app blocks, Blocked is what the score or the check refused; else it is what has 100 points.
func TestDBBotBlockedNumber(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx, from := context.Background(), time.Now().Add(-time.Hour)
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: "scan:100"})
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotSigns: "check.sign_one,check.refused"})
	// The route only detects, and a rule blocked.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotScore: 100, BotSigns: "scan:100"})
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "custom_rule", BotScore: 100, BotSigns: "scan:100"})
	f.decide(agentID, appID, WAFDecision{Action: "challenge", BotScore: 100, BotSigns: "scan:100"})
	f.decide(agentID, appID, WAFDecision{Action: "monitor", BotScore: 100, BotSigns: "scan:100"})
	for config, want := range map[string]int64{`{"bot_block": true}`: 2, `{"bot_block": false}`: 5, `{}`: 5} {
		f.limits(appID, config)
		numbers, err := f.repo.WAF.BotNumbers(ctx, f.project, appID, from)
		if err != nil {
			t.Fatal(err)
		}
		page, err := f.repo.WAF.ListDecisionsForApp(ctx, f.project, appID, AppDecisionsFilter{Bot: "blocked", From: from, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if numbers.Blocked.Total != want || int64(len(page.Rows)) != want {
			t.Errorf("%s: blocked %d, lists %d, want %d", config, numbers.Blocked.Total, len(page.Rows), want)
		}
		// What went through at 100 points is the same whatever the switch says.
		page, err = f.repo.WAF.ListDecisionsForApp(ctx, f.project, appID, AppDecisionsFilter{Bot: "would_be_blocked", From: from, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if numbers.WouldBeBlocked.Total != 2 || len(page.Rows) != 2 {
			t.Errorf("%s: would be blocked %d, lists %d, want 2", config, numbers.WouldBeBlocked.Total, len(page.Rows))
		}
	}
}

// What the score or the check is against and did not refuse: it only recorded, or something else blocked.
func TestDBBotWouldBeRefused(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx := context.Background()
	// Recorded only: 100 points from logins alone, and a check that would have refused.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotScore: 100, BotSigns: "logins:100", UserAgent: "guesser"})
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotSigns: "check.sign_one,check.refused", UserAgent: "driven"})
	// A rule blocked it, the score did not.
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "custom_rule", BotScore: 100, BotSigns: "scrape:100", UserAgent: "ruled"})
	f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: "scan:100", UserAgent: "refused"})

	programs, err := f.repo.WAF.BotPrograms(ctx, f.project, appID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range programs {
		got = append(got, fmt.Sprintf("%s %v %v", p.UserAgent, p.Refused, p.WouldBeRefused))
	}
	if want := []string{"refused true false", "ruled false true", "driven false true", "guesser false true"}; !slices.Equal(got, want) {
		t.Errorf("programs %v, want %v", got, want)
	}
	noticed, _, err := f.repo.WAF.BotNotices(ctx, []string{appID})
	if err != nil || noticed[appID] != 1 {
		t.Errorf("notices %v %v, want the one the score refused", noticed, err)
	}

	// Added as a good bot after being refused: the latest request says how the program stands.
	f.decide(agentID, appID, WAFDecision{Action: "allow", UserAgent: "refused", GoodBot: "Our monitor", URI: "/later"})
	programs, err = f.repo.WAF.BotPrograms(ctx, f.project, appID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(programs, func(p BotProgram) bool { return p.UserAgent == "refused" })
	if i < 0 || programs[i].Refused || programs[i].WouldBeRefused || programs[i].GoodBot != "Our monitor" || programs[i].Signs != "scan:100" {
		t.Errorf("a good bot now: %+v", programs)
	}
}

func TestDBBotNotices(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx := context.Background()
	refuse := func(userAgent, address string) {
		f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, BotSigns: "id.attack_tool:100", UserAgent: userAgent, RemoteAddr: address})
	}
	read := func() (int, string) {
		t.Helper()
		programs, engines, err := f.repo.WAF.BotNotices(ctx, []string{appID})
		if err != nil {
			t.Fatal(err)
		}
		return programs[appID], strings.Join(engines[appID], ",")
	}
	if n, e := read(); n != 0 || e != "" {
		t.Fatalf("before: %d %q", n, e)
	}
	refuse("curl/8", "192.0.2.1")
	refuse("curl/8", "192.0.2.1")
	refuse("curl/8", "192.0.2.2")
	refuse("Mozilla/5.0 (compatible; Googlebot/2.1)", "192.0.2.3")
	refuse("Mozilla/5.0 (compatible; Googlebot/2.1)", "192.0.2.4")
	// A score that only recorded is no refusal.
	f.decide(agentID, appID, WAFDecision{Action: "allow", BotScore: 100, UserAgent: "recorded"})
	if n, e := read(); n != 2 || e != "Googlebot" {
		t.Fatalf("notices: %d %q", n, e)
	}

	keys, err := f.repo.WAF.BotRefusedKeys(ctx, appID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // marking again adds nothing
		if err := f.repo.WAF.MarkBotProgramsSeen(ctx, f.project, appID, keys); err != nil {
			t.Fatal(err)
		}
	}
	seen, err := f.repo.WAF.BotProgramsSeen(ctx, f.project, appID)
	if err != nil || len(seen) != 3 { // two curl addresses and one engine
		t.Fatalf("seen: %v %v", err, seen)
	}
	if n, e := read(); n != 0 || e != "" {
		t.Fatalf("after looking: %d %q", n, e)
	}
	refuse("curl/8", "192.0.2.9")
	if n, _ := read(); n != 1 {
		t.Fatalf("a new program: %d", n)
	}

	// A client with many requests does not push a quiet one off the list, so looking covers it too.
	refuse("quiet", "192.0.2.50")
	noisy := make([]WAFDecision, botProgramMax+1)
	for i := range noisy {
		noisy[i] = WAFDecision{ProjectID: f.project, AgentID: agentID, AppID: appID, Action: "block", AnalyzeMethod: "bot", BotScore: 100,
			UserAgent: "noisy", RemoteAddr: "192.0.2.60", EventTime: time.Now()}
	}
	if err := f.repo.WAF.InsertDecisions(ctx, noisy); err != nil {
		t.Fatal(err)
	}
	programs, err := f.repo.WAF.BotPrograms(ctx, f.project, appID, time.Now().Add(-time.Hour))
	if err != nil || !slices.ContainsFunc(programs, func(p BotProgram) bool { return p.UserAgent == "quiet" }) {
		t.Fatalf("the quiet program is not listed: %v %v", err, programs)
	}

	// The list is bounded and the oldest entry goes first.
	many := make([]string, botSeenMax)
	for i := range many {
		many[i] = fmt.Sprintf("k%d", i)
	}
	if err := f.repo.WAF.MarkBotProgramsSeen(ctx, f.project, appID, many); err != nil {
		t.Fatal(err)
	}
	seen, err = f.repo.WAF.BotProgramsSeen(ctx, f.project, appID)
	if err != nil || len(seen) != botSeenMax || seen["engine:Googlebot"] || !seen["k0"] {
		t.Fatalf("bounded: %v %d", err, len(seen))
	}
	if err := f.repo.WAF.MarkBotProgramsSeen(ctx, f.second().project, appID, []string{"x"}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("another project: %v", err)
	}
}

func TestDBBotBlockAndLetIn(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx, other := context.Background(), f.second()
	stored := func() (doc struct {
		BotBlock  *bool              `json:"bot_block"`
		BotExempt []domain.BotExempt `json:"bot_exempt"`
		MaxConns  int                `json:"max_conns"`
	}) {
		t.Helper()
		var raw []byte
		if err := f.repo.DB.QueryRow(ctx, `SELECT proxy_config FROM apps WHERE id = $1`, appID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	f.limits(appID, `null`)
	on, off := true, false
	for _, block := range []*bool{&on, &off, nil} {
		generation := f.generation(agentID)
		if err := f.repo.WAF.SetBotBlock(ctx, f.project, appID, block); err != nil {
			t.Fatal(err)
		}
		if got := stored().BotBlock; (got == nil) != (block == nil) || got != nil && *got != *block {
			t.Fatalf("stored %v, want %v", got, block)
		}
		if f.generation(agentID) <= generation {
			t.Fatal("the agent's bundle was not raised")
		}
	}
	if err := f.repo.WAF.SetBotBlock(ctx, other.project, appID, &on); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("another project: %v", err)
	}

	// A write that does not name the keys keeps them.
	f.limits(appID, `{"bot_block": false, "bot_exempt": [{"network": "192.0.2.9", "until": "2000-01-01T00:00:00Z"}]}`)
	if _, err := f.repo.App.SetProxyConfig(ctx, appID, []byte(`{"max_conns": 5}`)); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got.BotBlock == nil || *got.BotBlock || len(got.BotExempt) != 1 || got.MaxConns != 5 {
		t.Fatalf("after an old client's write: %+v", got)
	}

	decision := func(remote string) domain.WAFDecisionFeedback {
		t.Helper()
		f.decide(agentID, appID, WAFDecision{Action: "block", AnalyzeMethod: "bot", BotScore: 100, RemoteAddr: remote})
		v := domain.WAFDecisionFeedback{ProjectID: f.project, AppID: appID, ActorUserID: f.user, Verdict: "false_positive"}
		if err := f.repo.DB.QueryRow(ctx, `SELECT id, recorded_at FROM waf_decisions WHERE app_id = $1 ORDER BY recorded_at DESC LIMIT 1`,
			appID).Scan(&v.DecisionID, &v.DecisionRecordedAt); err != nil {
			t.Fatal(err)
		}
		return v
	}
	verdicts := func() (n int) {
		t.Helper()
		if err := f.repo.DB.QueryRow(ctx, `SELECT count(*) FROM waf_decision_feedback WHERE app_id = $1`, appID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	now := time.Now()
	v := decision("[2001:db8::7]:443")
	generation := f.generation(agentID)
	feedback, added, list, err := f.repo.WAF.LetVisitorIn(ctx, v, now)
	if err != nil {
		t.Fatal(err)
	}
	// The ended entry is gone, the new one is stored, and the verdict with it.
	if feedback.ID == "" || added.Network != "2001:db8::/64" || len(list) != 1 || !slices.Equal(stored().BotExempt, list) ||
		verdicts() != 1 || f.generation(agentID) <= generation {
		t.Fatalf("%+v %v %v", feedback, added, stored().BotExempt)
	}
	// One exemption is ended and the others stay.
	f.limits(appID, `{"bot_exempt": [{"network": "192.0.2.9", "until": "2030-01-01T00:00:00Z"}, {"network": "2001:db8::/64", "until": "2030-01-01T00:00:00Z"}]}`)
	generation = f.generation(agentID)
	if err := f.repo.WAF.EndBotExempt(ctx, f.project, appID, "2001:db8::/64"); err != nil {
		t.Fatal(err)
	}
	if got := stored().BotExempt; len(got) != 1 || got[0].Network != "192.0.2.9" || f.generation(agentID) <= generation {
		t.Fatalf("after ending one: %v", got)
	}
	for name, err := range map[string]error{
		"gone":            f.repo.WAF.EndBotExempt(ctx, f.project, appID, "2001:db8::/64"),
		"another project": f.repo.WAF.EndBotExempt(ctx, other.project, appID, "192.0.2.9"),
	} {
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := f.repo.WAF.EndBotExempt(ctx, f.project, appID, "192.0.2.9"); err != nil || len(stored().BotExempt) != 0 {
		t.Fatalf("the last one: %v %v", err, stored().BotExempt)
	}
	for _, config := range []string{`null`, `{"bot_exempt": null}`} {
		f.limits(appID, config)
		if err := f.repo.WAF.EndBotExempt(ctx, f.project, appID, "192.0.2.9"); !errors.Is(err, pgx.ErrNoRows) {
			t.Errorf("%s: %v", config, err)
		}
	}

	// Without an address nothing is stored, the verdict included.
	if _, _, _, err := f.repo.WAF.LetVisitorIn(ctx, decision("unix:"), now); !errors.Is(err, ErrNoClientAddress) || verdicts() != 1 {
		t.Fatalf("no address: %v, %d verdicts", err, verdicts())
	}
	v.ProjectID = other.project
	if _, _, _, err := f.repo.WAF.LetVisitorIn(ctx, v, now); !errors.Is(err, pgx.ErrNoRows) || verdicts() != 1 {
		t.Fatalf("another project: %v", err)
	}
}

func TestDBBotBlockAddsSearchEngines(t *testing.T) {
	f, agentID, appID := botApp(t)
	ctx := context.Background()
	f.limits(appID, `{}`)
	actor := f.user
	policy := func(table, key, id string) (engines []string) {
		t.Helper()
		var raw []byte
		if err := f.repo.DB.QueryRow(ctx, `SELECT rules_json->'bot_protection'->'good_bots' FROM `+table+` WHERE `+key+` = $1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return engine.MissingSearchEngines(raw)
	}
	number := func(query string, args ...any) (n int64) {
		t.Helper()
		if err := f.repo.DB.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	projectRevision := func() int64 { return number(`SELECT waf_config_revision FROM projects WHERE id = $1`, f.project) }
	appRevision := func() int64 { return number(`SELECT waf_config_revision FROM apps WHERE id = $1`, appID) }
	blocking := func() int64 {
		return number(`SELECT count(*) FROM apps WHERE id = $1 AND proxy_config->>'bot_block' = 'true'`, appID)
	}
	add := func() SearchEngineSave {
		t.Helper()
		saved, err := f.repo.WAF.BlockBotsWithSearchEngines(ctx, f.project, appID, actor, 2)
		if err != nil {
			t.Fatal(err)
		}
		return saved
	}
	full := func() []byte {
		t.Helper()
		entries := make([]string, 97)
		for i := range entries {
			entries[i] = fmt.Sprintf(`{"id":"own%d","name":"own","user_agent":"own-tool-%d","skip":["score"]}`, i, i)
		}
		return []byte(`{"bot_protection":{"good_bots":[` + strings.Join(entries, ",") + `]}}`)
	}

	// The app has no rules of its own: the project's policy, which it uses, takes them.
	f.exec(`INSERT INTO project_configs (project_id, rules_json, sensitivity) VALUES ($1, '{"geo":{"block_ips":["192.0.2.7"]}}', 2)
		ON CONFLICT (project_id) DO UPDATE SET rules_json = EXCLUDED.rules_json`, f.project)
	before, own, generation := projectRevision(), appRevision(), f.generation(agentID)
	saved := add()
	if !saved.OfProject || len(saved.Added) != 4 || len(policy("project_configs", "project_id", f.project)) != 0 || blocking() != 1 {
		t.Fatalf("project: %+v", saved)
	}
	if projectRevision() != before+1 || appRevision() != own+1 || f.generation(agentID) <= generation ||
		number(`SELECT count(*) FROM waf_project_config_history WHERE project_id = $1 AND revision = $2 AND actor_user_id = $3
			AND rules_json->'geo'->'block_ips' ? '192.0.2.7'`, f.project, before+1, actor) != 1 ||
		number(`SELECT count(*) FROM app_configs WHERE app_id = $1`, appID) != 0 {
		t.Error("the project's policy was not saved as a save of the policy")
	}
	// Nothing missing: the policy stays as it is.
	if saved := add(); len(saved.Added) != 0 || projectRevision() != before+1 {
		t.Errorf("again: %+v", saved)
	}

	// The app has rules of its own without the list: the agent reads those, so they take the entries.
	f.exec(`INSERT INTO app_configs (app_id, rules_json) VALUES ($1, '{"geo":{}}')`, appID)
	before, own = projectRevision(), appRevision()
	saved = add()
	if saved.OfProject || len(saved.Added) != 4 || len(policy("app_configs", "app_id", appID)) != 0 {
		t.Fatalf("own rules: %+v", saved)
	}
	if projectRevision() != before || appRevision() != own+1 ||
		number(`SELECT count(*) FROM waf_app_config_history WHERE app_id = $1 AND revision = $2 AND actor_user_id = $3`, appID, own+1, actor) != 1 {
		t.Error("the app's rules were not saved as a save of the policy")
	}

	// No room: nothing changes, the switch included.
	f.exec(`UPDATE app_configs SET rules_json = $2 WHERE app_id = $1`, appID, full())
	f.limits(appID, `{}`)
	own, generation = appRevision(), f.generation(agentID)
	if _, err := f.repo.WAF.BlockBotsWithSearchEngines(ctx, f.project, appID, actor, 2); !errors.Is(err, engine.ErrGoodBotsFull) {
		t.Fatalf("full list: %v", err)
	}
	if blocking() != 0 || appRevision() != own || f.generation(agentID) != generation || len(policy("app_configs", "app_id", appID)) != 4 {
		t.Error("a full list changed something")
	}

	// Rules of its own that hold nothing are no rules, as on the agent.
	f.exec(`UPDATE app_configs SET rules_json = '{}' WHERE app_id = $1`, appID)
	f.exec(`DELETE FROM project_configs WHERE project_id = $1`, f.project)
	if saved := add(); !saved.OfProject || len(saved.Added) != 4 || len(policy("project_configs", "project_id", f.project)) != 0 {
		t.Errorf("empty rules: %+v", saved)
	}
	if _, err := f.repo.WAF.BlockBotsWithSearchEngines(ctx, f.second().project, appID, actor, 2); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("another project: %v", err)
	}
}
