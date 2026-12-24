package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// TracePolicyRow is a persisted runtime-security policy; it mirrors shared/hostpolicy.EnforcementPolicy.
// The agent owns the live in-memory PolicyEngine (it evaluates kernel events in real time), but the
// server is the source of truth: after a successful agent CRUD operation it stores the policy here,
// so it can be replayed when the agent reconnects with an empty engine.
type TracePolicyRow struct {
	ID                     string // server-side UUID
	AgentID                string
	PolicyID               *int // agent-assigned uint32, may be nil before first sync
	Name                   string
	Description            string
	Enabled                bool
	EventTypes             []string
	MinSeverity            string
	MatchComm              string
	MatchCommMode          string // exact | word | substring (migration 000093); "" is stored as substring
	MatchFilename          string
	MatchUID               *uint32
	MatchDestPort          string
	MatchDestIP            string
	Action                 string
	KillAcknowledged       bool   // operator confirmed a kill policy with no narrowing match
	EnforcementCoverage    string // standard or full; "" keeps the stored value, standard in a new row
	KernelEnforce          bool
	KernelEnforceRequested bool
	AutoDowngraded         bool
	EnforcementMode        string
	MITRETechniqueID       string
	MITRETechniqueName     string
	MITRETactic            string
	Severity               string
	Tags                   []string
	HitCount               int64
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

// UpsertTracePolicy stores a policy that has been accepted by the agent.
// If a row exists for (agent_id, policy_id) it is overwritten. Otherwise
// a new row is created. Returns the surrogate UUID.
func (r *EBPFRepo) UpsertTracePolicy(ctx context.Context, row *TracePolicyRow) (string, error) {
	if row.EventTypes == nil {
		row.EventTypes = []string{}
	}
	if row.Tags == nil {
		row.Tags = []string{}
	}
	eventTypesJSON, _ := json.Marshal(row.EventTypes)
	tagsJSON, _ := json.Marshal(row.Tags)

	var matchUID *int64
	if row.MatchUID != nil {
		v := int64(*row.MatchUID)
		matchUID = &v
	}
	// An agent that predates match_comm_mode reports none; it matches
	// substrings, so that is what the row records.
	commMode := row.MatchCommMode
	if commMode == "" {
		commMode = "substring"
	}

	// Try to update an existing row first (matched by agent_id + policy_id).
	if row.PolicyID != nil {
		var id string
		err := r.pool.QueryRow(ctx, `
			UPDATE ebpf_trace_policies
			   SET name = $3, description = $4, enabled = $5,
			       event_types = $6::jsonb, min_severity = $7,
			       match_comm = $8, match_filename = $9, match_uid = $10,
			       match_dest_port = $11, action = $12,
			       kernel_enforce = $13, kernel_enforce_requested = $14,
			       auto_downgraded = $15, enforcement_mode = $16,
			       mitre_technique_id = $17, mitre_technique_name = $18,
			       mitre_tactic = $19, severity = $20, tags = $21::jsonb,
			       match_dest_ip = $22, kill_acknowledged = $23,
			       match_comm_mode = $24,
			       enforcement_coverage = COALESCE(NULLIF($25, ''), enforcement_coverage),
			       updated_at = NOW()
			 WHERE agent_id = $1 AND policy_id = $2
		 RETURNING id`,
			row.AgentID, *row.PolicyID,
			row.Name, row.Description, row.Enabled,
			string(eventTypesJSON), row.MinSeverity,
			row.MatchComm, row.MatchFilename, matchUID,
			row.MatchDestPort, row.Action,
			row.KernelEnforce, row.KernelEnforceRequested,
			row.AutoDowngraded, row.EnforcementMode,
			row.MITRETechniqueID, row.MITRETechniqueName,
			row.MITRETactic, row.Severity, string(tagsJSON),
			row.MatchDestIP, row.KillAcknowledged,
			commMode, row.EnforcementCoverage,
		).Scan(&id)
		if err == nil {
			return id, nil
		}
		if err != pgx.ErrNoRows {
			return "", err
		}
	}

	var id string
	err := r.pool.QueryRow(ctx, `
		INSERT INTO ebpf_trace_policies (
		    agent_id, policy_id, name, description, enabled,
		    event_types, min_severity,
		    match_comm, match_filename, match_uid, match_dest_port, action,
		    kernel_enforce, kernel_enforce_requested, auto_downgraded, enforcement_mode,
		    mitre_technique_id, mitre_technique_name, mitre_tactic, severity, tags,
		    match_dest_ip, kill_acknowledged, match_comm_mode, enforcement_coverage
		) VALUES (
		    $1, $2, $3, $4, $5,
		    $6::jsonb, $7,
		    $8, $9, $10, $11, $12,
		    $13, $14, $15, $16,
		    $17, $18, $19, $20, $21::jsonb,
		    $22, $23, $24, COALESCE(NULLIF($25, ''), 'standard')
		) RETURNING id`,
		row.AgentID, row.PolicyID,
		row.Name, row.Description, row.Enabled,
		string(eventTypesJSON), row.MinSeverity,
		row.MatchComm, row.MatchFilename, matchUID, row.MatchDestPort, row.Action,
		row.KernelEnforce, row.KernelEnforceRequested, row.AutoDowngraded, row.EnforcementMode,
		row.MITRETechniqueID, row.MITRETechniqueName, row.MITRETactic, row.Severity, string(tagsJSON),
		row.MatchDestIP, row.KillAcknowledged, commMode, row.EnforcementCoverage,
	).Scan(&id)
	return id, err
}

// ListTracePoliciesByAgent returns every persisted policy for an agent,
// ordered by policy_id NULLS LAST so the UI shows a stable order.
func (r *EBPFRepo) ListTracePoliciesByAgent(ctx context.Context, agentID string) ([]TracePolicyRow, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, agent_id, policy_id, name, description, enabled,
		       event_types, min_severity,
		       match_comm, match_filename, match_uid, match_dest_port, action,
		       kernel_enforce, kernel_enforce_requested, auto_downgraded, enforcement_mode,
		       mitre_technique_id, mitre_technique_name, mitre_tactic, severity, tags,
		       match_dest_ip, kill_acknowledged, match_comm_mode, enforcement_coverage,
		       hit_count, created_at, updated_at
		  FROM ebpf_trace_policies
		 WHERE agent_id = $1
		 ORDER BY policy_id NULLS LAST, created_at`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []TracePolicyRow{}
	for rows.Next() {
		var row TracePolicyRow
		var eventTypesRaw, tagsRaw []byte
		var matchUID *int64
		var policyID *int32
		if err := rows.Scan(
			&row.ID, &row.AgentID, &policyID, &row.Name, &row.Description, &row.Enabled,
			&eventTypesRaw, &row.MinSeverity,
			&row.MatchComm, &row.MatchFilename, &matchUID, &row.MatchDestPort, &row.Action,
			&row.KernelEnforce, &row.KernelEnforceRequested, &row.AutoDowngraded, &row.EnforcementMode,
			&row.MITRETechniqueID, &row.MITRETechniqueName, &row.MITRETactic, &row.Severity, &tagsRaw,
			&row.MatchDestIP, &row.KillAcknowledged, &row.MatchCommMode, &row.EnforcementCoverage,
			&row.HitCount, &row.CreatedAt, &row.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if policyID != nil {
			v := int(*policyID)
			row.PolicyID = &v
		}
		if matchUID != nil {
			v := clampUint32FromInt64(*matchUID)
			row.MatchUID = &v
		}
		_ = json.Unmarshal(eventTypesRaw, &row.EventTypes)
		_ = json.Unmarshal(tagsRaw, &row.Tags)
		if row.EventTypes == nil {
			row.EventTypes = []string{}
		}
		if row.Tags == nil {
			row.Tags = []string{}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// KillBlocking is whether the Kill policies of a host also block in the kernel, as chosen in the
// dashboard: nil while nobody chose.
func (r *EBPFRepo) KillBlocking(ctx context.Context, agentID string) (on *bool, err error) {
	err = r.pool.QueryRow(ctx, `SELECT kill_blocking FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID).Scan(&on)
	return on, err
}

// SetKillBlocking stores the choice and returns the one it replaced. pgx.ErrNoRows when the
// project has no such agent.
func (r *EBPFRepo) SetKillBlocking(ctx context.Context, projectID, agentID string, on bool) (old *bool, err error) {
	// The row lock makes a second writer read what the first one stored.
	err = r.pool.QueryRow(ctx, `
		UPDATE agents a SET kill_blocking = $3
		  FROM (SELECT id, kill_blocking FROM agents
		         WHERE deleted_at IS NULL AND id = $1 AND project_id = $2 FOR UPDATE) before
		 WHERE a.id = before.id
		RETURNING before.kill_blocking`, agentID, projectID, on).Scan(&old)
	return old, err
}

// traceArgs are a TracePolicyRow's column values as stored (JSON lists,
// signed uid, "" comm mode stored as substring), shared by the writes.
type traceArgs struct {
	name, description, minSeverity, matchComm, matchFilename, matchDestPort, action  string
	enforcementMode, mitreTechniqueID, mitreTechniqueName, mitreTactic, severity     string
	matchDestIP, commMode, eventTypes, tags, coverage                                string
	enabled, kernelEnforce, kernelEnforceRequested, autoDowngraded, killAcknowledged bool
	matchUID                                                                         *int64
}

func traceRowArgs(row *TracePolicyRow) traceArgs {
	eventTypes, tags := row.EventTypes, row.Tags
	if eventTypes == nil {
		eventTypes = []string{}
	}
	if tags == nil {
		tags = []string{}
	}
	eventTypesJSON, _ := json.Marshal(eventTypes)
	tagsJSON, _ := json.Marshal(tags)
	var matchUID *int64
	if row.MatchUID != nil {
		v := int64(*row.MatchUID)
		matchUID = &v
	}
	commMode := row.MatchCommMode
	if commMode == "" {
		commMode = "substring" // as UpsertTracePolicy
	}
	return traceArgs{
		name: row.Name, description: row.Description, minSeverity: row.MinSeverity,
		matchComm: row.MatchComm, matchFilename: row.MatchFilename, matchDestPort: row.MatchDestPort, action: row.Action,
		enforcementMode: row.EnforcementMode, mitreTechniqueID: row.MITRETechniqueID, mitreTechniqueName: row.MITRETechniqueName,
		mitreTactic: row.MITRETactic, severity: row.Severity, matchDestIP: row.MatchDestIP, commMode: commMode,
		eventTypes: string(eventTypesJSON), tags: string(tagsJSON),
		enabled: row.Enabled, kernelEnforce: row.KernelEnforce, kernelEnforceRequested: row.KernelEnforceRequested,
		autoDowngraded: row.AutoDowngraded, killAcknowledged: row.KillAcknowledged, matchUID: matchUID,
		coverage: row.EnforcementCoverage,
	}
}

// ErrTracePolicyIDExhausted: no free policy id could be allocated (the agent
// numbers policies as uint32; the column is a signed int).
var ErrTracePolicyIDExhausted = errors.New("no trace policy id available for this agent")

// CreateTracePolicy inserts a new policy row with the next free policy_id of
// its agent (MAX+1) and returns the row's surrogate id and the policy id. The
// id is allocated and inserted in one statement under a per-agent advisory
// transaction lock, and the unique index on (agent_id, policy_id) (migration
// 000101) makes a clash a no-op that is retried; a create never updates an
// existing row. row.PolicyID is ignored and set on success.
func (r *EBPFRepo) CreateTracePolicy(ctx context.Context, row *TracePolicyRow) (string, int, error) {
	a := traceRowArgs(row)
	for attempt := 0; attempt < 3; attempt++ {
		id, policyID, err := r.createTracePolicyOnce(ctx, row.AgentID, a)
		if err != nil {
			return "", 0, err
		}
		if id != "" {
			row.PolicyID = &policyID
			return id, policyID, nil
		}
	}
	return "", 0, errors.New("trace policy id allocation kept conflicting")
}

func (r *EBPFRepo) createTracePolicyOnce(ctx context.Context, agentID string, a traceArgs) (string, int, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "trace-policy-id:"+agentID); err != nil {
		return "", 0, err
	}
	var (
		id       string
		policyID int
	)
	err = tx.QueryRow(ctx, `
		INSERT INTO ebpf_trace_policies (
		    agent_id, policy_id, name, description, enabled,
		    event_types, min_severity,
		    match_comm, match_filename, match_uid, match_dest_port, action,
		    kernel_enforce, kernel_enforce_requested, auto_downgraded, enforcement_mode,
		    mitre_technique_id, mitre_technique_name, mitre_tactic, severity, tags,
		    match_dest_ip, kill_acknowledged, match_comm_mode, enforcement_coverage
		)
		SELECT $1, n.next, $2, $3, $4,
		       $5::jsonb, $6,
		       $7, $8, $9, $10, $11,
		       $12, $13, $14, $15,
		       $16, $17, $18, $19, $20::jsonb,
		       $21, $22, $23, COALESCE(NULLIF($24, ''), 'standard')
		  FROM (SELECT COALESCE(MAX(policy_id), 0) + 1 AS next
		          FROM ebpf_trace_policies WHERE agent_id = $1) n
		 WHERE n.next <= 2147483647
		ON CONFLICT (agent_id, policy_id) WHERE policy_id IS NOT NULL DO NOTHING
		RETURNING id, policy_id`,
		agentID,
		a.name, a.description, a.enabled,
		a.eventTypes, a.minSeverity,
		a.matchComm, a.matchFilename, a.matchUID, a.matchDestPort, a.action,
		a.kernelEnforce, a.kernelEnforceRequested, a.autoDowngraded, a.enforcementMode,
		a.mitreTechniqueID, a.mitreTechniqueName, a.mitreTactic, a.severity, a.tags,
		a.matchDestIP, a.killAcknowledged, a.commMode, a.coverage,
	).Scan(&id, &policyID)
	if errors.Is(err, pgx.ErrNoRows) {
		// A clash (DO NOTHING) or an exhausted id space: tell them apart.
		var maxID *int
		if qerr := tx.QueryRow(ctx, `SELECT MAX(policy_id) FROM ebpf_trace_policies WHERE agent_id = $1`, agentID).Scan(&maxID); qerr != nil {
			return "", 0, qerr
		}
		if maxID != nil && *maxID >= 2147483647 {
			return "", 0, ErrTracePolicyIDExhausted
		}
		return "", 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", 0, err
	}
	return id, policyID, nil
}

// DeleteTracePolicyByPolicyID removes a single persisted policy identified
// by its agent-assigned numeric id.
func (r *EBPFRepo) DeleteTracePolicyByPolicyID(ctx context.Context, agentID string, policyID int) error {
	_, err := r.pool.Exec(ctx,
		`DELETE FROM ebpf_trace_policies WHERE agent_id = $1 AND policy_id = $2`,
		agentID, policyID)
	return err
}

// UpdateTracePolicyHitCounts merges live hit counts from the agent into
// ebpf_trace_policies. Only rows that match agent_id + policy_id are updated.
// Rows with no new hits (hit_count = 0) are intentionally excluded from the
// hitCounts map by the caller to avoid unnecessary writes.
func (r *EBPFRepo) UpdateTracePolicyHitCounts(ctx context.Context, agentID string, hitCounts map[uint32]uint64) error {
	for pid, hc := range hitCounts {
		_, err := r.pool.Exec(ctx,
			`UPDATE ebpf_trace_policies SET hit_count = $3, updated_at = NOW()
			  WHERE agent_id = $1 AND policy_id = $2`,
			agentID, clampInt32FromUint32(pid), clampInt64FromUint64(hc))
		if err != nil {
			return err
		}
	}
	return nil
}

// IncrementTracePolicyHitCount adds delta to the hit_count for the given
// (agent_id, policy_id) row. Because agent-assigned policy IDs can change
// across agent restarts, it first tries to match by policy_id and, if that
// affects 0 rows and policyName is non-empty, falls back to matching by name
// (also resyncing policy_id so future lookups by ID succeed).
func (r *EBPFRepo) IncrementTracePolicyHitCount(ctx context.Context, agentID string, policyID int, policyName string, delta int64) error {
	tag, err := r.pool.Exec(ctx,
		`UPDATE ebpf_trace_policies SET hit_count = hit_count + $3, updated_at = NOW()
		  WHERE agent_id = $1 AND policy_id = $2`,
		agentID, policyID, delta)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 || policyName == "" {
		return nil
	}
	// policy_id changed (agent restarted), match by name and resync the ID.
	_, err = r.pool.Exec(ctx,
		`UPDATE ebpf_trace_policies SET hit_count = hit_count + $3, policy_id = $4, updated_at = NOW()
		  WHERE agent_id = $1 AND name = $2`,
		agentID, policyName, delta, policyID)
	return err
}
