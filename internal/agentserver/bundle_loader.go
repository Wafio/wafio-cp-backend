package agentserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// projectBundleLoader is the BundleLoader of the control plane. It returns
// an empty bundle (generation=0) when the project has no agents registered
// yet, otherwise it forwards to the first WAF agent's bundle for that
// project so the existing fleet code keeps working unchanged.
type projectBundleLoader struct {
	repo           *repository.Repository
	goodBotFetcher *GoodBotFetcher // may be nil
}

// NewProjectBundleLoaderWithGoodBot creates a bundle loader that includes
// official good-bot IP ranges (fetched by the control plane) in every bundle.
func NewProjectBundleLoaderWithGoodBot(repo *repository.Repository, f *GoodBotFetcher) BundleLoader {
	return &projectBundleLoader{repo: repo, goodBotFetcher: f}
}

type miniBundle struct {
	// AgentID scopes Generation: the agent orders bundles only within one
	// agent identity (a re-registered agent is a new row).
	AgentID      string          `json:"agent_id,omitempty"`
	Generation   int64           `json:"generation"`
	ProjectID    string          `json:"project_id"`
	Apps         []bundleAppLite `json:"apps"`
	RulesJSON    json.RawMessage `json:"rules_json,omitempty"`
	Sensitivity  int             `json:"sensitivity,omitempty"`
	GoodBotCIDRs []string        `json:"good_bot_cidrs,omitempty"`
	// The IPv4 and IPv6 ranges of one crawler each, for the allowlist entry that names it. good_bot_cidrs
	// stays IPv4 and merged for agents that read nothing else.
	GooglebotCIDRs []string `json:"googlebot_cidrs,omitempty"`
	BingbotCIDRs   []string `json:"bingbot_cidrs,omitempty"`
	// GoodBotRanges holds the published addresses of each ready list a policy of the bundle names.
	GoodBotRanges map[string][]string `json:"good_bot_ranges,omitempty"`
	// GoodBotRangesStale names the lists of GoodBotRanges that were not fetched for readyListStale.
	GoodBotRangesStale []string `json:"good_bot_ranges_stale,omitempty"`
	// MaxConnections is the connection limit set for the agent; absent = automatic. An agent that
	// does not know the key ignores it.
	MaxConnections *int `json:"max_connections,omitempty"`
}

// knownGoodBots returns the ready lists that the policy names.
func knownGoodBots(rules json.RawMessage) []string {
	var doc struct {
		BotProtection struct {
			GoodBots []engine.GoodBot `json:"good_bots"`
		} `json:"bot_protection"`
	}
	_ = json.Unmarshal(rules, &doc) // a value of the wrong type leaves the rest decoded
	var ids []string
	for _, g := range doc.BotProtection.GoodBots {
		if g.Known != "" {
			ids = append(ids, g.Known)
		}
	}
	return ids
}

type bundleAppLite struct {
	AppID       string          `json:"app_id"`
	ListenHost  string          `json:"listen_host,omitempty"`
	ListenPort  int             `json:"listen_port,omitempty"`
	Upstream    string          `json:"upstream"`
	Mode        string          `json:"mode"`
	RulesJSON   json.RawMessage `json:"rules_json,omitempty"`
	Sensitivity int             `json:"sensitivity,omitempty"`
	// Per-app reverse-proxy config (migration 000061).
	ProxyConfig json.RawMessage `json:"proxy_config,omitempty"`
	// FastCGI config (migration 000044).
	FCGIDocRoot string `json:"fcgi_doc_root,omitempty"`
	FCGIIndex   string `json:"fcgi_index,omitempty"`
	// FCGIKeepConn is present only when true (migration 000123). An agent that reads it closes the
	// FastCGI connection after each reply unless it is set. One that does not know the key ignores
	// it: before 2.1.1 it keeps the connection open, 2.1.1 closes it.
	FCGIKeepConn bool `json:"fcgi_keep_conn,omitempty"`
	// Per-app custom WAF rules.
	CustomGUIRules    []json.RawMessage `json:"custom_gui_rules,omitempty"`
	CustomScriptRules []json.RawMessage `json:"custom_script_rules,omitempty"`
	CustomTuningRules []json.RawMessage `json:"custom_tuning_rules,omitempty"`
	// Maintenance is the stored maintenance object, present only while it is switched on
	// (migration 000119). An agent that does not know the key ignores it.
	Maintenance json.RawMessage `json:"maintenance,omitempty"`
	// TLS is present only while the app is in gateway mode (migration 000124): the agent then
	// terminates TLS for the hosts. It names an uploaded certificate by id and leaf and never carries
	// key material, since the agent keeps the bundle in plain text.
	TLS *repository.BundleTLS `json:"tls,omitempty"`
	// Compression, StaticFiles and Cache are the stored delivery objects, present only while their
	// enabled is true (migration 000127). An agent that does not know a key ignores it. The main host
	// name is in tls and the path prefix in proxy_config.
	Compression json.RawMessage `json:"compression,omitempty"`
	StaticFiles json.RawMessage `json:"static_files,omitempty"`
	Cache       json.RawMessage `json:"cache,omitempty"`
	// SessionCookies are the cookie names, besides the agent's own, that mark a visitor as signed in.
	// They are the list saved with the cache and are sent while compression or the cache is on, the
	// cache being off included, because compression asks the same question (BREACH). An agent that
	// does not know the key ignores it.
	SessionCookies []string `json:"session_cookies,omitempty"`
}

// LoadBundle returns the bundle for a specific agent. Only apps assigned to
// that agent (via waf_agent_apps) are included, so each agent only opens
// the ports that belong to it.
func (l *projectBundleLoader) LoadBundle(ctx context.Context, projectID, agentName string) ([]byte, int64, error) {
	if projectID == "" {
		return nil, 0, fmt.Errorf("missing project_id")
	}
	// An agent that is not registered yet gets the empty bundle.
	agentID, err := l.repo.EBPF.LookupAgentIDByName(ctx, projectID, agentName)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, err
	}
	return l.build(ctx, projectID, agentID, nil)
}

// BundleBytes returns the size of the bundle that is sent to the agent: what LoadBundle builds for
// it, after the rewrite NormalizeBundle makes, in the larger form an agent without bot_score gets.
// edit, when not nil, changes the application rows the bundle is built from, to measure a bundle that
// does not exist yet. It never changes the database.
func (l *projectBundleLoader) BundleBytes(ctx context.Context, projectID, agentID string, edit func([]repository.WAFBundleAppRow) []repository.WAFBundleAppRow) (int, error) {
	out, _, err := l.build(ctx, projectID, agentID, edit)
	if err != nil {
		return 0, err
	}
	out, _ = engine.NormalizeBundle(out)
	return len(engine.WithCrawlerNames(out, false)), nil
}

type builtSize struct {
	size int
	at   time.Time
}

// noteBundleSize keeps the size of a bundle built for a connected agent, for KnownBundleSize.
func (s *Server) noteBundleSize(agentID string, size int) {
	if agentID != "" {
		s.builtSizes.Store(agentID, builtSize{size, time.Now()})
	}
}

// KnownBundleSize returns the size of the bundle last built for the agent when it connected or a
// change was pushed to it, and when that was.
func (s *Server) KnownBundleSize(agentID string) (int, time.Time, bool) {
	v, ok := s.builtSizes.Load(agentID)
	b, _ := v.(builtSize)
	return b.size, b.at, ok
}

// bundleSizer is the part of a BundleLoader that can measure a bundle.
type bundleSizer interface {
	BundleBytes(ctx context.Context, projectID, agentID string, edit func([]repository.WAFBundleAppRow) []repository.WAFBundleAppRow) (int, error)
}

// BundleBytes returns the size in bytes of the bundle the agent with this id gets in a
// ServerMessage, and with edit, of the bundle it would get if its application rows were changed.
// See engine.MaxAgentBundleBytes for the largest bundle an agent accepts.
func (s *Server) BundleBytes(ctx context.Context, projectID, agentID string, edit func([]repository.WAFBundleAppRow) []repository.WAFBundleAppRow) (int, error) {
	sizer, ok := s.BundleLoader.(bundleSizer)
	if !ok {
		return 0, errors.New("the bundle loader cannot measure a bundle")
	}
	return sizer.BundleBytes(ctx, projectID, agentID, edit)
}

// bundleUpstream writes a FastCGI address over TCP as fcgi://host:port. The dashboard stored it
// without the slashes up to v2.3.0, and an agent of those versions refuses the whole bundle for it.
func bundleUpstream(upstream string) string {
	addr, fcgi := strings.CutPrefix(upstream, "fcgi:")
	if !fcgi || addr == "" || strings.HasPrefix(addr, "unix:") || strings.HasPrefix(addr, "/") {
		return upstream
	}
	return "fcgi://" + addr
}

// build makes the bundle of the agent with this id, and returns it with its generation. An empty
// agentID gives the empty bundle of an agent that is not registered yet.
func (l *projectBundleLoader) build(ctx context.Context, projectID, agentID string, edit func([]repository.WAFBundleAppRow) []repository.WAFBundleAppRow) ([]byte, int64, error) {
	mb := miniBundle{ProjectID: projectID}

	// The generation is read before what it counts. A change that is saved while this reads then has a higher
	// one of its own, and the bundle without it is refused as the older of the two.
	if agentID != "" {
		gen, err := l.repo.WAF.GetBundleGeneration(ctx, agentID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, err
		}
		mb.Generation = gen
		if mb.MaxConnections, err = l.repo.WAF.GetAgentConnectionLimit(ctx, projectID, agentID); err != nil {
			return nil, 0, err
		}
	}

	// Project-level config fallback for sensitivity / rules.
	pc, err := l.repo.Project.GetConfig(ctx, projectID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, err
	}
	if pc != nil {
		if len(pc.RulesJSON) > 0 {
			mb.RulesJSON = json.RawMessage(pc.RulesJSON)
		}
		mb.Sensitivity = pc.Sensitivity
	}

	if agentID == "" {
		out, _ := json.Marshal(&mb)
		return out, 0, nil
	}

	mb.AgentID = agentID
	rows, err := l.repo.WAF.ListAssignmentsForAgent(ctx, agentID)
	if err != nil {
		return nil, 0, err
	}
	if edit != nil {
		rows = edit(rows)
	}

	mb.Apps = make([]bundleAppLite, 0, len(rows))
	for _, a := range rows {
		if !a.InBundle() {
			continue
		}
		app := bundleAppLite{
			AppID:        a.AppID,
			ListenHost:   a.ListenHost,
			ListenPort:   a.ListenPort,
			Upstream:     bundleUpstream(a.Upstream),
			Mode:         a.Mode,
			FCGIDocRoot:  a.FCGIDocRoot,
			FCGIIndex:    a.FCGIIndex,
			FCGIKeepConn: a.FCGIKeepConn,
		}
		if len(a.ProxyConfig) > 0 {
			app.ProxyConfig = json.RawMessage(a.ProxyConfig)
		}
		if len(a.RulesJSON) > 0 {
			app.RulesJSON = json.RawMessage(a.RulesJSON)
		}
		if a.Sensitivity > 0 {
			app.Sensitivity = a.Sensitivity
		}
		if maintenanceOn(a.Maintenance) {
			app.Maintenance = json.RawMessage(a.Maintenance)
		}
		app.TLS = a.TLS
		if repository.DeliveryEnabled(a.Compression) {
			app.Compression = json.RawMessage(a.Compression)
		}
		if repository.DeliveryEnabled(a.StaticFiles) {
			app.StaticFiles = json.RawMessage(a.StaticFiles)
		}
		if repository.DeliveryEnabled(a.Cache) {
			app.Cache = json.RawMessage(a.Cache)
		}
		app.SessionCookies = repository.BundleSessionCookies(a.Compression, a.Cache)
		guiRules, err := l.repo.WafCustomRules.ListGUIRulesRaw(ctx, a.AppID)
		if err != nil {
			return nil, 0, err
		}
		if len(guiRules) > 0 {
			app.CustomGUIRules = guiRules
		}
		scriptRules, err := l.repo.WafCustomRules.ListScriptRulesRaw(ctx, a.AppID)
		if err != nil {
			return nil, 0, err
		}
		if len(scriptRules) > 0 {
			if allowed := sandboxedScriptRules(a.AppID, scriptRules); len(allowed) > 0 {
				app.CustomScriptRules = allowed
			}
		}
		tuningRules, err := l.repo.WafCustomRules.ListTuningRulesRaw(ctx, a.AppID)
		if err != nil {
			return nil, 0, err
		}
		if len(tuningRules) > 0 {
			app.CustomTuningRules = tuningRules
		}
		mb.Apps = append(mb.Apps, app)
	}

	// Include good-bot IP ranges fetched by the control plane.
	// Agents that have no outbound internet still get up-to-date bot IP ranges.
	if l.goodBotFetcher != nil {
		if cidrs := l.goodBotFetcher.GetCIDRs(); len(cidrs) > 0 {
			mb.GoodBotCIDRs = cidrs
		}
		mb.GooglebotCIDRs = l.goodBotFetcher.CrawlerCIDRs("Googlebot")
		mb.BingbotCIDRs = l.goodBotFetcher.CrawlerCIDRs("Bingbot")
	}
	known := knownGoodBots(mb.RulesJSON)
	for _, app := range mb.Apps {
		known = append(known, knownGoodBots(app.RulesJSON)...)
	}
	if len(known) > 0 {
		// An agent keeps the bundle it has when this fails: one without the ranges would take the
		// named programs for strangers.
		if mb.GoodBotRanges, mb.GoodBotRangesStale, err = l.repo.WAF.GoodBotRanges(ctx, known); err != nil {
			return nil, 0, err
		}
	}

	out, err := json.Marshal(&mb)
	if err != nil {
		return nil, 0, err
	}
	return out, mb.Generation, nil
}

// maintenanceOn reports whether a stored maintenance object has its switch on.
func maintenanceOn(raw []byte) bool {
	var m struct {
		Enabled bool `json:"enabled"`
	}
	return json.Unmarshal(raw, &m) == nil && m.Enabled
}
