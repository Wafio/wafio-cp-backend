package agentserver

import (
	"context"
	"log"
	"net"
	"slices"
	"strings"
	"time"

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

// redactDecisionAtIngest removes credentials from a decision in place before
// it is stored, streamed or recorded in the block window: the
// same redaction a current WAF agent applies, again here for older agents.
// Idempotent. It returns the URI as received, for the block window's
// login-scope lookups.
func redactDecisionAtIngest(dec *agentv1.WAFDecisionEvent) (rawURI string) {
	if dec == nil {
		return ""
	}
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
// arrives from a WAF agent. All block actions are recorded: LoginProtection
// and BlockPolicy have a persistent unblock mechanism; all other categories
// (the semantic detections) are recorded as informational-only entries.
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
		if cat == "BlockPolicy" {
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
		ttl = 1 * time.Hour
	default:
		// Semantic block: no persistent agent state.
		// UnblockType is intentionally empty; Delete handler will only
		// remove the entry from the list without sending an unblock command.
		reason = strings.Join(categories, ", ")
		ttl = 1 * time.Hour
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
	key := projectID + "|" + appID
	now := time.Now()
	exceptions, cached := s.lockouts.get(key, now)
	if !cached {
		exceptions = s.loadLoginExceptions(projectID, appID)
		s.lockouts.put(key, exceptions, now)
	}
	exc := loginLockoutException(exceptions, uri, pattern)
	if exc == nil || exc.LoginProtection == nil || exc.LoginProtection.LockoutSec <= 0 {
		return fallback
	}
	return time.Duration(exc.LoginProtection.LockoutSec) * time.Second
}

// loadLoginExceptions reads and parses the path exceptions that apply to an
// app (its own rules, else the project's). nil on any failure; the caller
// caches that too, so a broken rules JSON is not re-read per block.
func (s *Server) loadLoginExceptions(projectID, appID string) []engine.PathExceptionConfig {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	var rulesJSON []byte
	// Prefer per-app rules when appID is known: only an app of the agent's
	// own project; the agent-reported id is not trusted.
	if appID != "" && s.Repo.WAF != nil {
		if ac, err := s.Repo.WAF.GetAppConfigForProject(ctx, projectID, appID); err == nil && ac != nil && len(ac.RulesJSON) > 0 {
			rulesJSON = ac.RulesJSON
		}
	}
	// Fall back to project-level rules.
	if len(rulesJSON) == 0 && s.Repo.Project != nil {
		if pc, err := s.Repo.Project.GetConfig(ctx, projectID); err == nil && pc != nil {
			rulesJSON = pc.RulesJSON
		}
	}
	if len(rulesJSON) == 0 {
		return nil
	}

	result, err := engine.LoadRuleMapFromJSON(rulesJSON)
	if err != nil || result == nil {
		return nil
	}
	return result.PathExceptions
}

// UnblockEntry mirrors the type in the agent package so the server can build
// management bundles without importing the agent package (cycle-free).
type UnblockEntry struct {
	Type  string `json:"type"`
	Scope string `json:"scope,omitempty"`
	Key   string `json:"key"`
}
