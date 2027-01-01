package agentserver

import (
	"bytes"
	"context"
	"log"
	"maps"
	"net"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// notifyStored signals the stored-decision subscribers (the Decisions tab of
// an app) of every (project, app) among rows, which the decision writer has
// just written. Signalling after the write, not on receipt, means a tab that
// fetches on the signal finds the rows.
func (s *Server) notifyStored(rows []repository.WAFDecision) {
	if s.Broker == nil || !s.Broker.HasStoredSubscribers() {
		return
	}
	byProject := make(map[string]map[string]struct{}, 1)
	for _, r := range rows {
		if !looksLikeUUID(r.AppID) {
			continue // stored without an app; no app's Decisions tab shows it
		}
		apps := byProject[r.ProjectID]
		if apps == nil {
			apps = make(map[string]struct{}, 1)
			byProject[r.ProjectID] = apps
		}
		apps[strings.ToLower(r.AppID)] = struct{}{}
	}
	for projectID, apps := range byProject {
		s.Broker.NotifyStored(projectID, apps)
	}
}

// listenTargets returns a cached host:port → app_id lookup for the project.
// Refreshed on a 30 s TTL: short enough to react to new app routes, long
// enough to avoid hot-pathing a SQL query on every WAF decision.
func (s *Server) listenTargets(projectID string) map[string]string {
	if s == nil || s.Repo == nil || s.Repo.App == nil || projectID == "" {
		return nil
	}
	s.listenMu.RLock()
	entry, ok := s.listenCache[projectID]
	s.listenMu.RUnlock()
	if ok && time.Since(entry.loadedAt) < listenCacheTTL {
		return entry.hosts
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	hosts, err := s.Repo.App.ListListenTargets(ctx, projectID)
	if err != nil {
		log.Printf("[agentserver] listen-target lookup failed project=%s: %v", projectID, err)
		// Fall back to the previous cached value if any.
		return entry.hosts
	}
	s.listenMu.Lock()
	s.listenCache[projectID] = listenCacheEntry{hosts: hosts, loadedAt: time.Now()}
	s.listenMu.Unlock()
	return hosts
}

// enrichDecision fills dec.AppId when the agent reported it as empty or as
// the "static" sentinel (used by --static-upstream mode). The lookup is
// host-based: dec.Host is matched against apps.listen_host:listen_port for
// the project. If no match is found the field is left as-is.
func (s *Server) enrichDecision(projectID string, dec *agentv1.WAFDecisionEvent) {
	if dec == nil {
		return
	}
	if looksLikeUUID(dec.GetAppId()) {
		return
	}
	hosts := s.listenTargets(projectID)
	if len(hosts) == 0 {
		return
	}
	if id, ok := hosts[dec.GetHost()]; ok {
		dec.AppId = id
	}
}

// persistDecision writes a single live WAF decision to waf_decisions so the
// dashboard's periodic poll reflects the same numbers as the SSE stream.
// Runs in a goroutine: never blocks the gRPC receive loop.
func (s *Server) persistDecision(projectID, agentName string, dec *agentv1.WAFDecisionEvent) {
	if s == nil || s.Repo == nil || s.Repo.WAF == nil || dec == nil {
		return
	}
	agentID := s.resolveAgentID(projectID, agentName)
	if agentID == "" {
		return // agent row not yet registered; the next decision after a host-keyed
		// telemetry call will succeed.
	}
	// Resolve country code from remote IP using the control-plane GeoLookup.
	cc := ""
	if s.GeoLookup != nil {
		remoteIP := dec.GetRemoteIp()
		// Strip port if present.
		if host, _, err := net.SplitHostPort(remoteIP); err == nil {
			remoteIP = host
		}
		if remoteIP != "" {
			cc, _ = s.GeoLookup.Country(remoteIP)
		}
	}
	// Queued rather than written here: one goroutine and one round trip per
	// decision is what this path used to do, and it does not survive the
	// traffic a WAF exists to handle. See decisionWriter.
	s.writer.EnqueueOwned(s.projectOwner(projectID), decisionRowFromEvent(projectID, agentID, cc, dec))
}

// Bounds of the bot fields of a decision (docs/agent-protocol.md).
const (
	maxBotSignsBytes = 1024
	maxGoodBotChars  = 100
	// Engine keys a decision keeps. No key is longer than 32 bytes: only known ones are kept.
	maxTuningEngines = 20
)

// Bounds of the text of a decision (docs/agent-protocol.md). The last decisions of every project stay in memory for the
// streams of the dashboard, so one message must not be large.
const (
	maxDecisionTextBytes    = 4 << 10
	maxDecisionTargetBytes  = 16 << 10 // the address, its query, the two copies of the body
	maxDecisionHeaderBytes  = 8 << 10  // one value
	maxDecisionHeadersBytes = 32 << 10 // all names and values
	maxDecisionHeaders      = 1024
	maxDecisionCategories   = 64
)

// boundDecision cuts every text of a decision to its bound, in place, and drops the fields this version does not know.
func boundDecision(dec *agentv1.WAFDecisionEvent) {
	m := dec.ProtoReflect()
	m.SetUnknown(nil)
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.StringKind || fd.IsList() || fd.IsMap() {
			return true
		}
		limit := maxDecisionTextBytes
		switch fd.Name() {
		case "uri", "query_params", "body_preview", "request_body":
			limit = maxDecisionTargetBytes
		}
		if s := v.String(); len(s) > limit {
			m.Set(fd, protoreflect.ValueOfString(clipBytes(s, limit)))
		}
		return true
	})
	if len(dec.Categories) > maxDecisionCategories {
		dec.Categories = slices.Clone(dec.Categories[:maxDecisionCategories])
	}
	for i, c := range dec.Categories {
		dec.Categories[i] = clipBytes(c, 256)
	}
	dec.RequestHeaders = boundHeaders(dec.RequestHeaders, dec.GetMatchSource())
}

// boundHeaders returns the headers within their bounds, the one the match source names first. It is a new map: one that
// was large keeps its memory when its entries are deleted.
func boundHeaders(all map[string]string, source string) map[string]string {
	if len(all) == 0 || len(all) > maxDecisionHeaders {
		return nil // no agent takes so many from a request
	}
	names := slices.Sorted(maps.Keys(all))
	slices.SortStableFunc(names, func(a, b string) int {
		named := func(s string) int {
			if len(source) > len("header:") && strings.EqualFold(source[len("header:"):], s) {
				return 0
			}
			return 1
		}
		return named(a) - named(b)
	})
	kept := make(map[string]string, len(all))
	left := maxDecisionHeadersBytes
	for _, name := range names {
		value := clipBytes(all[name], maxDecisionHeaderBytes)
		if size := len(name) + len(value); size <= left {
			kept[name], left = value, left-size
		}
	}
	return kept
}

// clipBytes returns s, or a copy of its first n bytes without a broken character at the end.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return strings.Clone(s[:n])
}

// capBotFields holds the bot fields of a decision to their bounds, in place.
func capBotFields(dec *agentv1.WAFDecisionEvent) {
	dec.BotScore = max(dec.GetBotScore(), 0)
	if signs := dec.GetBotSigns(); len(signs) > maxBotSignsBytes {
		// Cut after the last whole sign.
		dec.BotSigns = signs[:max(strings.LastIndexByte(signs[:maxBotSignsBytes+1], ','), 0)]
	}
	if name := []rune(dec.GetGoodBot()); len(name) > maxGoodBotChars {
		dec.GoodBot = string(name[:maxGoodBotChars])
	}
	if !domain.ValidRequestID(dec.GetRequestId()) {
		dec.RequestId = ""
	}
}

// capTuningFields holds the fields of a decision that an exemption can name to their bounds, in place.
// A name of another form and an unknown engine are dropped; without both there is nothing to exempt.
func capTuningFields(dec *agentv1.WAFDecisionEvent) {
	components := keepValid(dec.GetTuningComponents(), engine.MaxExemptComponents,
		func(c string) bool { return engine.CheckExemptComponent(c) == nil })
	engines := keepValid(dec.GetTuningEngines(), maxTuningEngines, engine.KnownSemanticEngine)
	if components == nil || engines == nil {
		components, engines = nil, nil
	}
	dec.TuningComponents, dec.TuningEngines = components, engines
}

// keepValid returns a new list of the first n different values that ok accepts, nil when there is none.
func keepValid(values []string, n int, ok func(string) bool) []string {
	var kept []string
	for _, v := range values {
		if len(kept) == n {
			break
		}
		if ok(v) && !slices.Contains(kept, v) {
			kept = append(kept, v)
		}
	}
	return kept
}

// redactDecisionAtIngest removes credentials from a decision in place before
// it is stored, streamed or recorded in the block window: the
// same redaction a current WAF agent applies, again here for older agents.
// It also holds every text to its bound. Idempotent. It returns the URI before redaction, for the block window's
// login-scope lookups.
func redactDecisionAtIngest(dec *agentv1.WAFDecisionEvent) (rawURI string) {
	if dec == nil {
		return ""
	}
	boundDecision(dec)
	capBotFields(dec)
	capTuningFields(dec)
	rawURI = dec.GetUri()
	// match_source_exact is unset (false) from agents that predate it: their
	// match sources are treated as guesses and exempt no secret-named value.
	m := domain.DecisionMatch(dec.GetMatchSource(), dec.GetMatchSourceExact(), dec.GetCategories())
	dec.RequestHeaders = domain.RedactDecisionHeaders(dec.GetRequestHeaders(), m)
	dec.QueryParams = domain.RedactDecisionQuery(dec.GetQueryParams(), m)
	dec.Uri = domain.RedactDecisionURI(rawURI, m)
	// The flagged value never reaches the control plane: a body copy shorter
	// than the request body may hide another value of the target past the cut.
	size := int(dec.GetBodySize())
	dec.BodyPreview = domain.RedactDecisionBodyCopy(dec.GetBodyPreview(), dec.GetContentType(), m, domain.BodyCopyComplete(dec.GetBodyPreview(), size, domain.DecisionBodyPreviewMax))
	dec.RequestBody = domain.RedactDecisionBodyCopy(dec.GetRequestBody(), dec.GetContentType(), m, domain.BodyCopyComplete(dec.GetRequestBody(), size, domain.DecisionRequestBodyMax))
	return rawURI
}

// decisionRowFromEvent maps a WAFDecisionEvent to a waf_decisions row. Fields an older agent does not
// send (coverage, status) arrive as zero values and are stored NULL; rule_based and hybrid are stored as
// semantic.
func decisionRowFromEvent(projectID, agentID, countryCode string, dec *agentv1.WAFDecisionEvent) repository.WAFDecision {
	return repository.WAFDecision{
		ProjectID:      projectID,
		AgentID:        agentID,
		AppID:          dec.GetAppId(),
		Host:           dec.GetHost(),
		Method:         dec.GetMethod(),
		URI:            dec.GetUri(),
		RemoteAddr:     dec.GetRemoteIp(),
		CountryCode:    countryCode,
		UserAgent:      dec.GetUserAgent(),
		Action:         dec.GetAction(),
		Score:          int(dec.GetScore()),
		Categories:     dec.GetCategories(),
		MatchDetail:    dec.GetMatchDetail(),
		AnalyzeMethod:  domain.CanonicalAnalyzeMethod(dec.GetAnalyzeMethod()),
		ContentType:    dec.GetContentType(),
		BodySize:       int(dec.GetBodySize()),
		BodyPreview:    dec.GetBodyPreview(),
		CWE:            dec.GetCwe(),
		LatencyUS:      int(dec.GetLatencyUs()),
		EventTime:      time.Unix(dec.GetTsUnix(), 0).UTC(),
		MatchSource:    dec.GetMatchSource(),
		RequestHeaders: dec.GetRequestHeaders(),
		RequestBody:    dec.GetRequestBody(),
		QueryParams:    dec.GetQueryParams(),
		PayloadType:    dec.GetPayloadType(),
		Coverage:       dec.GetCoverage(),
		Status:         int(dec.GetStatus()),
		BotScore:       int(dec.GetBotScore()),
		BotSigns:       dec.GetBotSigns(),
		GoodBot:        dec.GetGoodBot(),
		RequestID:      dec.GetRequestId(),
		SignedIn:       dec.GetSignedIn(),

		TuningComponents: dec.GetTuningComponents(),
		TuningEngines:    dec.GetTuningEngines(),
	}
}

// DecisionWriterStats exposes the writer's counters for monitoring. Dropped is
// the number the queue could not accept; a non-zero value means the database
// could not keep up with live traffic and decisions were lost.
func (s *Server) DecisionWriterStats() DecisionWriterStats {
	if s == nil {
		return DecisionWriterStats{}
	}
	return s.writer.Stats()
}

// StopDecisionWriter flushes queued decisions and stops the writer. Call it on
// shutdown, before the process exits, or the last batch is lost.
func (s *Server) StopDecisionWriter() {
	if s == nil {
		return
	}
	s.writer.Stop()
}

// recordBlockWindowEntry is called (in a goroutine) when a block decision
// arrives from a WAF agent. Only a refusal that lasts is recorded, the lockout
// of a login protection or the block of the block policy: any other request is
// judged on its own, so its client is not blocked afterwards.
//
// rawURI is the URI before ingest redaction: the lockout TTL
// lookup and an old agent's URI-keyed login scope need it; the entry's Path
// shows the redacted one.
func (s *Server) recordBlockWindowEntry(projectID, agentName string, dec *agentv1.WAFDecisionEvent, rawURI string) {
	// Callers run this on its own goroutine; a panic must not kill the process.
	defer recoverPanic("record-block-window")
	if s == nil || s.BlockWindow == nil {
		return
	}
	categories := dec.GetCategories()
	if len(categories) == 0 {
		return
	}

	agentID := s.resolveAgentID(projectID, agentName)
	if agentID == "" {
		return
	}

	ip := dec.GetRemoteIp()
	uri := rawURI

	var unblockType, unblockScope, unblockKey, reason string
	var ttl time.Duration
	var inKernel bool

	// A body over the size limit is no security event. An agent of v1 names the category body_limit.
	if slices.Contains(categories, "BodyLimit") || slices.Contains(categories, "body_limit") {
		return
	}

	// Check for persistent-block categories (LoginProtection takes priority).
	for _, cat := range categories {
		if cat == "LoginProtection" {
			reason = "LoginProtection"
			break
		}
		if cat == "Policy" || cat == "BlockPolicy" {
			reason = "BlockPolicy"
		}
	}

	switch reason {
	case "LoginProtection":
		unblockType = "login_scope"
		unblockScope = loginUnblockScopeURI(projectID, dec, uri)
		unblockKey = ip
		ttl = s.lookupLoginLockoutTTL(projectID, dec.GetAppId(), uri, loginMatchPattern(dec))
	case "BlockPolicy":
		unblockType = "blockpolicy"
		unblockScope = ""
		unblockKey = ip
		rules := s.lockoutRulesOf(projectID, dec.GetAppId())
		ttl = rules.blockFor
		inKernel = rules.blockInKernel
		if ttl <= 0 {
			ttl = time.Hour
		}
	default:
		return
	}

	entry := BlockEntry{
		ID:           newBlockEntryID(),
		ProjectID:    projectID,
		AgentID:      agentID,
		Key:          ip,
		KeyType:      "ip",
		Reason:       reason,
		Path:         dec.GetUri(),
		ExpiresAt:    time.Now().Add(ttl),
		BlockedAt:    time.Now(),
		UnblockType:  unblockType,
		UnblockScope: unblockScope,
		UnblockKey:   unblockKey,
		InKernel:     inKernel,
	}
	s.BlockWindow.Record(entry)
}

// loginUnblockScope is the rate-limit scope whose buckets an unblock of a
// LoginProtection block clears on the agent. A current agent keys
// them by the matched path exception and names it in match_source
// ("path:<pattern>"); an older agent sends no match source and keys them by
// the request URI.
func loginUnblockScope(projectID string, dec *agentv1.WAFDecisionEvent) string {
	return loginUnblockScopeURI(projectID, dec, dec.GetUri())
}

// loginUnblockScopeURI is loginUnblockScope with the request URI as the agent
// sent it (before ingest redaction).
func loginUnblockScopeURI(projectID string, dec *agentv1.WAFDecisionEvent, uri string) string {
	if pattern := loginMatchPattern(dec); pattern != "" {
		return engine.LoginProtectionScope(projectID, pattern)
	}
	return "login:" + projectID + ":" + uri
}

// loginMatchPattern is the path exception pattern a LoginProtection block
// names in match_source ("path:<pattern>"), or "" (an older agent).
func loginMatchPattern(dec *agentv1.WAFDecisionEvent) string {
	if pattern, ok := strings.CutPrefix(dec.GetMatchSource(), "path:"); ok {
		return pattern
	}
	return ""
}

// loginLockoutException finds the path exception whose login protection
// produced a block: the one with the reported pattern, else (older agent) the
// first one with login protection that matches the request URI.
func loginLockoutException(exceptions []engine.PathExceptionConfig, uri, pattern string) *engine.PathExceptionConfig {
	if pattern != "" {
		for i := range exceptions {
			if exc := &exceptions[i]; !exc.Disabled && exc.Path == pattern && exc.LoginProtection != nil {
				return exc
			}
		}
	}
	// Only a rule with login protection blocks a login, and matching another one costs a compile.
	for i := range exceptions {
		if lp := exceptions[i].LoginProtection; lp == nil || !lp.Enabled {
			continue
		}
		if exc := engine.MatchPathException(uri, exceptions[i:i+1]); exc != nil {
			return exc
		}
	}
	return nil
}

// lookupLoginLockoutTTL attempts to find the actual lockout_sec for the
// path exception that blocked (loginLockoutException) from the app or project
// rules. Falls back to 30 minutes if the config cannot be read or no matching
// rule is found.
func (s *Server) lookupLoginLockoutTTL(projectID, appID, uri, pattern string) time.Duration {
	const fallback = 30 * time.Minute
	if s.Repo == nil {
		return fallback
	}
	exc := loginLockoutException(s.lockoutRulesOf(projectID, appID).exceptions, uri, pattern)
	if exc == nil || exc.LoginProtection == nil || exc.LoginProtection.LockoutSec <= 0 {
		return fallback
	}
	return time.Duration(exc.LoginProtection.LockoutSec) * time.Second
}

// lockoutRulesOf returns the rules of an app that decide how long a block lasts, from the cache when it has them.
func (s *Server) lockoutRulesOf(projectID, appID string) lockoutRules {
	if s.Repo == nil {
		return lockoutRules{}
	}
	key, now := projectID+"|"+appID, time.Now()
	rules, cached := s.lockouts.get(key, now)
	if !cached {
		rules = s.loadLockoutRules(projectID, appID)
		s.lockouts.put(key, rules, now)
	}
	return rules
}

// loadLockoutRules reads and parses the rules that apply to an app (its own,
// else the project's). Empty on any failure; the caller caches that too, so a
// broken rules JSON is not re-read per block.
func (s *Server) loadLockoutRules(projectID, appID string) lockoutRules {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var rulesJSON []byte
	// Prefer per-app rules when appID is known: only an app of the agent's
	// own project; the agent-reported id is not trusted.
	if appID != "" && s.Repo.WAF != nil {
		if ac, err := s.Repo.WAF.GetAppConfigForProject(ctx, projectID, appID); err == nil && ac != nil && !replacesNothing(ac.RulesJSON) {
			rulesJSON = ac.RulesJSON
		}
	}
	// Fall back to project-level rules.
	if len(rulesJSON) == 0 && s.Repo.Project != nil {
		if pc, err := s.Repo.Project.GetConfig(ctx, projectID); err == nil && pc != nil {
			rulesJSON = pc.RulesJSON
		}
	}
	return parseLockoutRules(rulesJSON)
}

// replacesNothing reports whether an app with these rules of its own runs those of the project, as in the bundle.
func replacesNothing(rulesJSON []byte) bool {
	switch string(bytes.TrimSpace(rulesJSON)) {
	case "", "{}", "[]", "null":
		return true
	}
	return false
}

func parseLockoutRules(rulesJSON []byte) lockoutRules {
	if len(rulesJSON) == 0 {
		return lockoutRules{}
	}
	result, err := engine.LoadRuleMapFromJSON(rulesJSON)
	if err != nil || result == nil {
		return lockoutRules{}
	}
	rules := lockoutRules{exceptions: result.PathExceptions}
	if bp := result.BlockPolicy; bp != nil {
		rules.blockFor = time.Duration(bp.BlockDurationSec) * time.Second
		rules.blockInKernel = bp.Target == engine.BlockTargetKernel
	}
	return rules
}

// UnblockEntry mirrors the type in the agent package so the server can build
// management bundles without importing the agent package (cycle-free).
type UnblockEntry struct {
	Type  string `json:"type"`
	Scope string `json:"scope,omitempty"`
	Key   string `json:"key"`
}
