package repository

import (
	"context"
	"encoding/json"
	"path/filepath"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// AgentWithHostInfo is defined in domain; the alias keeps this package's API.
type AgentWithHostInfo = domain.AgentWithHostInfo

// healthColumns is the SELECT list scanned by scanHealth, in order.
const healthColumns = `analyze_panics_total, engine_panics_total, partial_coverage_total,
	             parse_budget_exhausted_total, script_incomplete_total, script_errors_total,
	             script_rules_rejected_total, script_runs_in_flight, agent_panics_total,
	             analyze_latency_p50_us, analyze_latency_p95_us, analyze_latency_p99_us,
	             analyze_latency_samples, waf_regex_rules_dropped_total, waf_bundle_source,
	             waf_bundle_generation, waf_health_updated_at, script_rules`

// agentHealthDest returns the scan destinations matching healthColumns.
func agentHealthDest(a *AgentWithHostInfo) []any {
	return []any{&a.AnalyzePanicsTotal, &a.EnginePanicsTotal, &a.PartialCoverageTotal,
		&a.ParseBudgetExhaustedTotal, &a.ScriptIncompleteTotal, &a.ScriptErrorsTotal,
		&a.ScriptRulesRejectedTotal, &a.ScriptRunsInFlight, &a.AgentPanicsTotal,
		&a.AnalyzeLatencyP50Us, &a.AnalyzeLatencyP95Us, &a.AnalyzeLatencyP99Us,
		&a.AnalyzeLatencySamples, &a.RegexRulesDroppedTotal, &a.BundleSource,
		&a.BundleGeneration, &a.WAFHealthUpdatedAt, &a.ScriptRules}
}

// ListAgentsForUser returns all agents (any kind) visible to the user,
// optionally scoped to a project. Used by the fleet UI.
// Visibility is current project membership, never agents.user_id (the
// registrant): a member removed from a project stops seeing its agents. When userID is
// empty the membership filter is skipped (caller must
// verify project access first).
func (r *EBPFRepo) ListAgentsForUser(ctx context.Context, userID, projectID, kind string) ([]AgentWithHostInfo, error) {
	args := []any{}
	q := `SELECT id, name, kind, COALESCE(project_id::text,''), COALESCE(host_id::text,''),
	             last_seen, created_at,
	             COALESCE(hostname,''), COALESCE(version,''),
	             COALESCE(host_os,''), COALESCE(host_os_version,''), COALESCE(host_kernel,''),
	             COALESCE(host_arch,''), COALESCE(host_cpu_count,0), COALESCE(host_memory,0),
	             COALESCE(host_virt,''), host_boot_time, host_updated_at, host_info,
	             proxy_listen_port, max_connections,
	             ` + healthColumns + `
	        FROM agents WHERE deleted_at IS NULL AND 1=1`
	if userID != "" {
		args = append(args, userID)
		q += ` AND project_id IN (SELECT pm.project_id FROM project_members pm WHERE pm.user_id = $` + itoa(len(args)) + `::uuid)`
	}
	if projectID != "" {
		args = append(args, projectID)
		q += ` AND project_id = $` + itoa(len(args))
	}
	if kind != "" {
		args = append(args, kind)
		q += ` AND kind = $` + itoa(len(args))
	}
	q += ` ORDER BY created_at DESC`

	rows, err := r.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AgentWithHostInfo, 0, 16)
	for rows.Next() {
		var a AgentWithHostInfo
		var hi []byte
		dest := []any{&a.ID, &a.Name, &a.Kind, &a.ProjectID, &a.HostID,
			&a.LastSeen, &a.CreatedAt,
			&a.Hostname, &a.Version,
			&a.HostOS, &a.HostOSVersion, &a.HostKernel,
			&a.HostArch, &a.HostCPUCount, &a.HostMemory,
			&a.HostVirt, &a.HostBootTime, &a.HostUpdatedAt, &hi,
			&a.ProxyListenPort, &a.MaxConnections}
		err := rows.Scan(append(dest, agentHealthDest(&a)...)...)
		if err != nil {
			return nil, err
		}
		if len(hi) > 0 {
			a.HostInfo = hi
		}
		a.IsOnline = AgentIsOnline(a.LastSeen)
		out = append(out, a)
	}
	return out, rows.Err()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if n < 0 {
		neg = true
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ListAgentsByProject returns all host agents for a project (excludes WAF agents).
func (r *EBPFRepo) ListAgentsByProject(ctx context.Context, projectID string) ([]EBPFAgent, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, user_id, COALESCE(project_id::text,''), name, last_seen, created_at
		 FROM agents WHERE deleted_at IS NULL AND project_id = $1 AND kind != 'waf' ORDER BY last_seen DESC NULLS LAST`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	agents := []EBPFAgent{}
	for rows.Next() {
		var a EBPFAgent
		if err := rows.Scan(&a.ID, &a.UserID, &a.ProjectID, &a.Name, &a.LastSeen, &a.CreatedAt); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

// ListNonWAFAgentsByHostInProject returns non-WAF agents for a host, restricted
// to one project.
//
// The unscoped variant below takes a host id and nothing else, and every HTTP
// caller was handing it a value straight out of a query string. A host id from
// another tenant resolved to that tenant's agent, which is a cross-tenant leak.
// Callers that serve a request must use this one; project_id is not optional
// context here, it is the authorisation.
func (r *EBPFRepo) ListNonWAFAgentsByHostInProject(ctx context.Context, hostID, projectID string) ([]EBPFAgent, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, user_id, COALESCE(project_id::text,''), name, last_seen, created_at
		 FROM agents WHERE deleted_at IS NULL AND host_id = $1 AND project_id = $2 AND kind != 'waf'
		 ORDER BY last_seen DESC NULLS LAST`, hostID, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	agents := []EBPFAgent{}
	for rows.Next() {
		var a EBPFAgent
		if err := rows.Scan(&a.ID, &a.UserID, &a.ProjectID, &a.Name, &a.LastSeen, &a.CreatedAt); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

// ListNonWAFAgentsByHost returns non-WAF agents for a specific host, across all
// projects. Only for callers that have already established the tenant, such as
// internal aggregation; anything serving an HTTP request wants the InProject
// variant above.
func (r *EBPFRepo) ListNonWAFAgentsByHost(ctx context.Context, hostID string) ([]EBPFAgent, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id, user_id, COALESCE(project_id::text,''), name, last_seen, created_at
		 FROM agents WHERE deleted_at IS NULL AND host_id = $1 AND kind != 'waf'
		 ORDER BY last_seen DESC NULLS LAST`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	agents := []EBPFAgent{}
	for rows.Next() {
		var a EBPFAgent
		if err := rows.Scan(&a.ID, &a.UserID, &a.ProjectID, &a.Name, &a.LastSeen, &a.CreatedAt); err != nil {
			return nil, err
		}
		agents = append(agents, a)
	}
	return agents, rows.Err()
}

// ListAgentsByHost returns all agents attached to a specific host (both
// eBPF and WAF kinds). Used by the Host detail page so operators can see
// which processes are currently reporting from a given machine.
func (r *EBPFRepo) ListAgentsByHost(ctx context.Context, hostID string) ([]AgentWithHostInfo, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, name, COALESCE(kind,'host'), COALESCE(project_id::text,''), COALESCE(host_id::text,''),
		       last_seen, created_at,
		       COALESCE(hostname,''), COALESCE(version,''),
		       COALESCE(host_os,''), COALESCE(host_os_version,''), COALESCE(host_kernel,''),
		       COALESCE(host_arch,''), COALESCE(host_cpu_count,0), COALESCE(host_memory,0),
		       COALESCE(host_virt,''), host_boot_time, host_updated_at, host_info,
		       max_connections,
		       `+healthColumns+`
		  FROM agents
		 WHERE deleted_at IS NULL AND host_id = $1
		 ORDER BY kind, created_at DESC`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AgentWithHostInfo, 0, 4)
	for rows.Next() {
		var a AgentWithHostInfo
		var hi []byte
		dest := []any{&a.ID, &a.Name, &a.Kind, &a.ProjectID, &a.HostID,
			&a.LastSeen, &a.CreatedAt,
			&a.Hostname, &a.Version,
			&a.HostOS, &a.HostOSVersion, &a.HostKernel,
			&a.HostArch, &a.HostCPUCount, &a.HostMemory,
			&a.HostVirt, &a.HostBootTime, &a.HostUpdatedAt, &hi, &a.MaxConnections}
		if err := rows.Scan(append(dest, agentHealthDest(&a)...)...); err != nil {
			return nil, err
		}
		if len(hi) > 0 {
			a.HostInfo = hi
		}
		a.BinaryPath, a.InstallDir, a.ServiceName, a.ServiceUser = parseAgentProcessMeta(hi, a.Kind)
		a.IsOnline = AgentIsOnline(a.LastSeen)
		out = append(out, a)
	}
	return out, rows.Err()
}

func parseAgentProcessMeta(hi []byte, kind string) (binaryPath, installDir, serviceName, serviceUser string) {
	if len(hi) > 0 {
		var meta struct {
			BinaryPath  string `json:"binary_path"`
			InstallDir  string `json:"install_dir"`
			ServiceName string `json:"service_name"`
			ServiceUser string `json:"service_user"`
		}
		if err := json.Unmarshal(hi, &meta); err == nil {
			binaryPath = meta.BinaryPath
			installDir = meta.InstallDir
			serviceName = meta.ServiceName
			serviceUser = meta.ServiceUser
		}
	}
	if binaryPath == "" {
		if kind == "waf" {
			binaryPath = "/usr/local/bin/wafio-waf-agent"
		} else {
			binaryPath = "/usr/local/bin/wafio-host-agent"
		}
	}
	if installDir == "" && binaryPath != "" {
		installDir = filepath.Dir(binaryPath)
	}
	if serviceName == "" {
		if kind == "waf" {
			serviceName = "wafio-waf-agent.service"
		} else {
			serviceName = "wafio-host-agent.service"
		}
	}
	if serviceUser == "" {
		serviceUser = "root"
	}
	return binaryPath, installDir, serviceName, serviceUser
}
