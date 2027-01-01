package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// AgentHostInfoRow is defined in domain; the alias keeps this package's API.
type AgentHostInfoRow = domain.AgentHostInfoRow

// UpdateAgentHostInfo stores the full JSON snapshot plus the denormalised
// columns used for filtering in the UI. Also keeps last_seen fresh.
func (r *EBPFRepo) UpdateAgentHostInfo(ctx context.Context, projectID, agentID string, h AgentHostInfoRow) error {
	var bootTS *time.Time
	if h.BootUnix > 0 {
		t := time.Unix(h.BootUnix, 0).UTC()
		bootTS = &t
	}
	// Scoped by project_id as the mandatory second isolation layer.
	_, err := r.pool.Exec(ctx, `
		UPDATE agents
		   SET host_info       = $2::jsonb,
		       host_os         = NULLIF($3,''),
		       host_os_version = NULLIF($4,''),
		       host_kernel     = NULLIF($5,''),
		       host_arch       = NULLIF($6,''),
		       host_cpu_count  = NULLIF($7::int,0),
		       host_memory     = NULLIF($8::bigint,0),
		       host_virt       = NULLIF($9,''),
		       host_boot_time  = $10,
		       host_updated_at = NOW(),
		       hostname        = COALESCE(NULLIF($11,''), hostname),
		       version         = COALESCE(NULLIF($12,''), version),
		       last_seen       = NOW()
		 WHERE deleted_at IS NULL AND id = $1 AND project_id = $13`,
		agentID, string(h.Raw), h.OS, h.OSVersion, h.Kernel, h.Arch,
		h.CPUCount, h.MemoryTotal, h.VirtType, bootTS, h.Hostname, h.Version,
		projectID,
	)
	return err
}

// AgentWAFHealth is the latest inspection-health set a WAF agent reported on
// its heartbeat (proto Heartbeat fields 5-8 and 11-19). Counters are
// cumulative since the agent process started; ScriptRunsInFlight is a gauge;
// AnalyzeLatency* summarise the agent's last 5 minutes in microseconds. A nil
// field was not reported (agent predates the field, or no analyses in the
// latency window).
type AgentWAFHealth struct {
	AnalyzePanicsTotal        *int64
	EnginePanicsTotal         *int64
	PartialCoverageTotal      *int64
	ParseBudgetExhaustedTotal *int64

	ScriptIncompleteTotal    *int64
	ScriptErrorsTotal        *int64
	ScriptRulesRejectedTotal *int64
	ScriptRunsInFlight       *int64
	AgentPanicsTotal         *int64
	AnalyzeLatencyP50Us      *int64
	AnalyzeLatencyP95Us      *int64
	AnalyzeLatencyP99Us      *int64
	AnalyzeLatencySamples    *int64
	// Field 20 (migration 000097): custom rules dropped at bundle
	// load for an invalid or oversized regex, cumulative since agent start.
	RegexRulesDroppedTotal *int64
	// Fields 9-10 (migration 000099): where the WAF config in force
	// came from (live|cache|cache_stale|"" none|unknown) and its generation.
	BundleSource     *string
	BundleGeneration *int64
}

// Reported is true when at least one field is present.
func (h AgentWAFHealth) Reported() bool {
	for _, v := range []*int64{
		h.AnalyzePanicsTotal, h.EnginePanicsTotal, h.PartialCoverageTotal, h.ParseBudgetExhaustedTotal,
		h.ScriptIncompleteTotal, h.ScriptErrorsTotal, h.ScriptRulesRejectedTotal, h.ScriptRunsInFlight,
		h.AgentPanicsTotal, h.AnalyzeLatencyP50Us, h.AnalyzeLatencyP95Us, h.AnalyzeLatencyP99Us,
		h.AnalyzeLatencySamples, h.RegexRulesDroppedTotal, h.BundleGeneration,
	} {
		if v != nil {
			return true
		}
	}
	return h.BundleSource != nil
}

// UpdateAgentWAFHealth stores the latest heartbeat counters for one agent.
// A heartbeat with no counters (old agent) leaves the stored values alone.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) UpdateAgentWAFHealth(ctx context.Context, projectID, agentID string, h AgentWAFHealth) error {
	if projectID == "" || agentID == "" || !h.Reported() {
		return nil
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE agents
		   SET analyze_panics_total         = $3,
		       engine_panics_total          = $4,
		       partial_coverage_total       = $5,
		       parse_budget_exhausted_total = $6,
		       script_incomplete_total      = $7,
		       script_errors_total          = $8,
		       script_rules_rejected_total  = $9,
		       script_runs_in_flight        = $10,
		       agent_panics_total           = $11,
		       analyze_latency_p50_us       = $12,
		       analyze_latency_p95_us       = $13,
		       analyze_latency_p99_us       = $14,
		       analyze_latency_samples      = $15,
		       waf_regex_rules_dropped_total = $16,
		       waf_bundle_source            = $17,
		       waf_bundle_generation        = $18,
		       waf_health_updated_at        = NOW()
		 WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID,
		h.AnalyzePanicsTotal, h.EnginePanicsTotal, h.PartialCoverageTotal, h.ParseBudgetExhaustedTotal,
		h.ScriptIncompleteTotal, h.ScriptErrorsTotal, h.ScriptRulesRejectedTotal, h.ScriptRunsInFlight,
		h.AgentPanicsTotal, h.AnalyzeLatencyP50Us, h.AnalyzeLatencyP95Us, h.AnalyzeLatencyP99Us,
		h.AnalyzeLatencySamples, h.RegexRulesDroppedTotal,
		h.BundleSource, h.BundleGeneration,
	)
	return err
}

// UpdateAgentFeatures stores what the WAF agent reported in Hello: whether it can run script rules
// (engine.AgentScriptRules), whether it supports maintenance mode (engine.AgentMaintenanceMode),
// whether it serves TLS certificates (engine.AgentTLSCertificates), whether it applies each_value in
// custom rules (engine.AgentRuleEachValue) and whether their regexes read long text
// (engine.AgentRuleLongText); nil = unknown. Called on every
// connect, so an agent replaced by an older build goes back to unknown or false. An unchanged row is
// not written: many connects of one agent would queue on its row lock and hold the pool.
//
// hostBound says that the stream's credential is bound to a host. When a credential is bound to the
// agent row (to its host, kind waf and name), only such a stream writes the TLS flag: a project-wide
// credential connecting under the same name must not switch off, or on, what the agent of that
// host reported, since the flag is one of the checks before a key is sent. Any other row takes the
// flag from any stream, as the other two flags. A row can have a host without such a credential: a
// project-wide agent that a host was linked to by its host name, whose own stream must still write
// the flag.
func (r *EBPFRepo) UpdateAgentFeatures(ctx context.Context, projectID, agentID string, scriptRules, maintenance, tlsCertificates, eachValue, longText *bool, hostBound bool) error {
	if r == nil || r.pool == nil {
		return nil
	}
	const tlsFlag = `CASE WHEN $6::boolean OR NOT EXISTS (
		            SELECT 1 FROM mtls_credentials c WHERE c.project_id = agents.project_id AND c.host_id IS NOT NULL
		               AND c.host_id = agents.host_id AND c.agent_kind = 'waf' AND c.agent_name = agents.name
		        ) THEN $5::boolean ELSE tls_certificates END`
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET script_rules = $3, maintenance_mode = $4, tls_certificates = `+tlsFlag+`, rule_each_value = $7, rule_long_text = $8
		 WHERE deleted_at IS NULL AND id = $1 AND project_id = $2
		   AND (script_rules, maintenance_mode, tls_certificates, rule_each_value, rule_long_text)
		       IS DISTINCT FROM ($3::boolean, $4::boolean, `+tlsFlag+`, $7::boolean, $8::boolean)`,
		agentID, projectID, scriptRules, maintenance, tlsCertificates, hostBound, eachValue, longText)
	return err
}

// AgentScriptRules returns what UpdateAgentFeatures stored for the agent:
// nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentScriptRules(ctx context.Context, agentID string) (*bool, error) {
	var scriptRules *bool
	err := r.pool.QueryRow(ctx,
		`SELECT script_rules FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&scriptRules)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return scriptRules, err
}

// AgentRuleEachValue returns what UpdateAgentFeatures stored for the agent: whether it applies each_value
// in custom rules. nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentRuleEachValue(ctx context.Context, agentID string) (*bool, error) {
	var eachValue *bool
	err := r.pool.QueryRow(ctx,
		`SELECT rule_each_value FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&eachValue)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return eachValue, err
}

// AgentBodySpool says whether the agent takes proxy_config.body_spool, as UpdateEdgeFeatures stored
// it: nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentBodySpool(ctx context.Context, agentID string) (*bool, error) {
	var bodySpool *bool
	err := r.pool.QueryRow(ctx,
		`SELECT body_spool FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&bodySpool)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return bodySpool, err
}

// AgentFingerprintHeaders says whether the agent takes proxy_config.fingerprint_headers_any_peer, as
// UpdateEdgeFeatures stored it: nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentFingerprintHeaders(ctx context.Context, agentID string) (*bool, error) {
	var takes *bool
	err := r.pool.QueryRow(ctx,
		`SELECT fingerprint_headers FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&takes)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return takes, err
}

// AgentCrawlerAddresses says whether the agent takes proxy_config.verify_crawler_addresses, as
// UpdateEdgeFeatures stored it: nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentCrawlerAddresses(ctx context.Context, agentID string) (*bool, error) {
	var takes *bool
	err := r.pool.QueryRow(ctx,
		`SELECT crawler_addresses FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&takes)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return takes, err
}

// AgentBotScore says whether the agent gives each request a bot score, as UpdateEdgeFeatures stored it:
// nil when unknown, when the agent is a host agent, or when it does not exist.
func (r *EBPFRepo) AgentBotScore(ctx context.Context, agentID string) (*bool, error) {
	var takes *bool
	err := r.pool.QueryRow(ctx,
		`SELECT bot_score FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&takes)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return takes, err
}

// AgentMaintenanceMode returns what UpdateAgentFeatures stored for the agent: whether it supports
// maintenance mode. nil when unknown (it never connected), when the agent is a host agent, or when it
// does not exist.
func (r *EBPFRepo) AgentMaintenanceMode(ctx context.Context, agentID string) (*bool, error) {
	var maintenance *bool
	err := r.pool.QueryRow(ctx,
		`SELECT maintenance_mode FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&maintenance)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return maintenance, err
}

// GetAgentHostInfo returns the latest host_info JSON blob for an agent.
// If the given agentID has no host_info (e.g. it's a WAF agent), it falls back
// to the most recently seen host-kind agent in the same project.
func (r *EBPFRepo) GetAgentHostInfo(ctx context.Context, agentID string) (json.RawMessage, error) {
	var raw json.RawMessage
	// First: try the requested agent directly
	err := r.pool.QueryRow(ctx,
		`SELECT host_info FROM agents WHERE deleted_at IS NULL AND id = $1 AND host_info IS NOT NULL`, agentID,
	).Scan(&raw)
	if err == nil && len(raw) > 0 {
		return raw, nil
	}
	// Fallback: find the host agent in the same project with the freshest host_info
	err = r.pool.QueryRow(ctx,
		`SELECT host_info FROM agents
		  WHERE deleted_at IS NULL AND project_id = (SELECT project_id FROM agents WHERE deleted_at IS NULL AND id = $1)
		    AND kind = 'host'
		    AND host_info IS NOT NULL
		  ORDER BY last_seen DESC NULLS LAST
		  LIMIT 1`, agentID,
	).Scan(&raw)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// GetAgentSSHPorts returns the sshd listener ports the host agent last
// reported (host_info.ssh_ports). Nil when the agent never reported them;
// the firewall lockout guard then assumes 22.
func (r *EBPFRepo) GetAgentSSHPorts(ctx context.Context, projectID, agentID string) ([]uint16, error) {
	var raw []byte
	err := r.pool.QueryRow(ctx,
		`SELECT host_info->'ssh_ports' FROM agents WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID,
	).Scan(&raw)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var ports []uint16
	if err := json.Unmarshal(raw, &ports); err != nil {
		return nil, err
	}
	return ports, nil
}

// firewallFeaturesColumn tells an agent that lists no feature from one that never reported.
const firewallFeaturesColumn = `COALESCE(a.host_info->'firewall_features', CASE WHEN a.host_info IS NOT NULL THEN '[]'::jsonb END)`

// GetAgentFirewallFeatures returns the optional firewall capabilities the
// host agent last reported (host_info.firewall_features, e.g. "geo_allow").
// Nil when the agent reported no host info yet; empty when its host info lists none (agents older
// than geo allow mode).
func (r *EBPFRepo) GetAgentFirewallFeatures(ctx context.Context, projectID, agentID string) ([]string, error) {
	var raw []byte
	err := r.pool.QueryRow(ctx,
		`SELECT `+firewallFeaturesColumn+` FROM agents a WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID,
	).Scan(&raw)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var features []string
	if err := json.Unmarshal(raw, &features); err != nil {
		return nil, err
	}
	return features, nil
}
