package repository

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/fairshare"
)

type EBPFRepo struct {
	retryMu   sync.Mutex
	retryPool *fairshare.Pool[telemetryRetryEntry]
	// retryNow and retryCapacity override the clock and
	// telemetryRetryCapacity (tests).
	retryNow      func() time.Time
	retryCapacity int
	pool          *pgxpool.Pool
	store         *HostEventStore
	eventCache    *traceEventCache
	// projects resolves a project's owning account for the per-account
	// fair share of the retry pool and the live views; nil charges
	// each project to itself.
	projects *ProjectRepo
	// agentTenants caches agent -> (owner, project) for the live views;
	// tenantOf replaces that lookup (tests only).
	agentTenants agentTenantCache
	tenantOf     func(agentID string) liveTenant
	// enfLive holds each agent's newest enforcement rows for the live host
	// stream (live_feed.go).
	enfLive liveFeed[EnforcementLogRow]
}

// SetHostEventStore attaches a HostEventStore for TimescaleDB-backed host telemetry.
func (r *EBPFRepo) SetHostEventStore(s *HostEventStore) {
	r.store = s
	// The store shares its write queues between accounts.
	s.ownerOf = func(agentID string) string { return r.agentTenant(context.Background(), agentID).owner }
}

// EBPFAgent is defined in domain; the alias keeps this package's API.
type EBPFAgent = domain.EBPFAgent

// AgentLivenessWindow is the one "online" rule for agents: a heartbeat or
// telemetry push within the window. Agents heartbeat every 30 s, so this is
// three missed beats. Every list, stream and delete guard uses it, so the
// dashboard and the API agree on what online means.
const AgentLivenessWindow = domain.AgentLivenessWindow

// AgentIsOnline applies AgentLivenessWindow to a last_seen timestamp.
func AgentIsOnline(lastSeen *time.Time) bool {
	return lastSeen != nil && time.Since(*lastSeen) <= AgentLivenessWindow
}

// NormalizeAgentKind maps a requested agent kind onto the agents.kind CHECK
// constraint (host|waf, migration 000031). "ebpf" is the pre-000031 name of
// "host" and is still accepted; empty means host. ok is false for anything
// else.
func NormalizeAgentKind(kind string) (normalized string, ok bool) {
	switch kind {
	case "", "host", "ebpf":
		return "host", true
	case "waf":
		return "waf", true
	default:
		return "", false
	}
}

// RegisterAgent creates a new host agent entry. Kept for backward
// compatibility with older callers; new code should call RegisterAgentKind.
func (r *EBPFRepo) RegisterAgent(ctx context.Context, userID, projectID, name, apiKey string) (*EBPFAgent, error) {
	return r.RegisterAgentKind(ctx, userID, projectID, name, apiKey, "host")
}

// RegisterAgentKind creates a new agent of the given kind ("host" | "waf";
// the legacy "ebpf" is stored as "host").
func (r *EBPFRepo) RegisterAgentKind(ctx context.Context, userID, projectID, name, apiKey, kind string) (*EBPFAgent, error) {
	normalized, ok := NormalizeAgentKind(kind)
	if !ok {
		return nil, fmt.Errorf("unsupported agent kind %q", kind)
	}
	kind = normalized
	agent := &EBPFAgent{Kind: kind}
	err := r.pool.QueryRow(ctx,
		`INSERT INTO agents (user_id, project_id, name, kind)
		 SELECT $1, $2, $3, $4
		  WHERE (SELECT count(*) FROM agents WHERE project_id = $2 AND deleted_at IS NULL) < $5
		 RETURNING id, user_id, project_id, name, created_at`,
		userID, projectID, name, kind, agentsPerProjectLimit,
	).Scan(&agent.ID, &agent.UserID, &agent.ProjectID, &agent.Name, &agent.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAgentLimit
	}
	return agent, err
}

// MaxAgentsPerProject bounds the live agent rows of one project:
// agents connecting over gRPC or the host-key ingest under a name the
// project does not know yet are registered automatically, so one credential
// could otherwise create agent rows without end. Every insert path checks
// it; existing agents always reconnect.
const MaxAgentsPerProject = 20000

// agentsPerProjectLimit is the cap the inserts use (tests lower it).
var agentsPerProjectLimit = MaxAgentsPerProject

// ErrAgentLimit is returned when a new agent row would exceed
// MaxAgentsPerProject. Count and insert are one statement, so concurrent
// inserts at the limit can pass together; the overshoot is bounded by that
// concurrency.
var ErrAgentLimit = errors.New("agent limit reached for the project")

// TouchAgentLastSeen updates the last_seen timestamp for an agent.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) TouchAgentLastSeen(ctx context.Context, projectID, agentID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID)
	return err
}

// TouchAgentLastSeenByName updates last_seen for the agent row matching
// (project_id, name). Used by the gRPC stream where the agent identity is
// resolved via mTLS credential rather than host-key, so we don't have an
// agent_id directly. Returns nil if no row matched.
func (r *EBPFRepo) TouchAgentLastSeenByName(ctx context.Context, projectID, name string) error {
	if projectID == "" || name == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() WHERE deleted_at IS NULL AND project_id = $1 AND name = $2`,
		projectID, name)
	return err
}

// LookupAgentIDByName returns the agent_id for a (project_id, name) pair.
// Used by the gRPC stream to attribute live WAF decisions to a row in
// agents, needed for the waf_decisions.agent_id foreign key.
func (r *EBPFRepo) LookupAgentIDByName(ctx context.Context, projectID, name string) (string, error) {
	if projectID == "" || name == "" {
		return "", nil
	}
	var id string
	err := r.pool.QueryRow(ctx,
		`SELECT id FROM agents WHERE deleted_at IS NULL AND project_id = $1 AND name = $2 ORDER BY last_seen DESC NULLS LAST LIMIT 1`,
		projectID, name,
	).Scan(&id)
	return id, err
}

// LookupAgentByName returns the agent_id and kind for a (project_id, name)
// pair. Returns ("", "", nil) when no row is found (pgx returns pgx.ErrNoRows
// which is mapped to empty strings here for convenience).
// WAF-kind rows are preferred over eBPF rows when duplicates exist (e.g. after
// a botched migration created both).
func (r *EBPFRepo) LookupAgentByName(ctx context.Context, projectID, name string) (id, kind string, err error) {
	if projectID == "" || name == "" {
		return "", "", nil
	}
	e := r.pool.QueryRow(ctx,
		`SELECT id, COALESCE(kind, 'waf') FROM agents
		 WHERE deleted_at IS NULL AND project_id = $1 AND name = $2
		 ORDER BY CASE WHEN COALESCE(kind,'waf') = 'waf' THEN 0 ELSE 1 END,
		          last_seen DESC NULLS LAST
		 LIMIT 1`,
		projectID, name,
	).Scan(&id, &kind)
	if e != nil {
		// pgx.ErrNoRows or other error: return empty, not an error
		return "", "", nil
	}
	return id, kind, nil
}

// UpsertUnattachedAgent returns the id of an existing unattached agent row
// for (project_id, name, kind), or creates one. Used when an eBPF agent
// connects via mTLS without a host_key; the host_id column stays NULL and
// the mTLS cert already proves project membership, so no second credential
// is required.
func (r *EBPFRepo) UpsertUnattachedAgent(ctx context.Context, projectID, name, kind string) (string, error) {
	if name == "" {
		name = kind
	}
	// Fast path: existing unattached row.
	var id string
	err := r.pool.QueryRow(ctx,
		`SELECT id FROM agents
		  WHERE deleted_at IS NULL AND project_id = $1 AND name = $2 AND kind = $3 AND host_id IS NULL
		  ORDER BY last_seen DESC NULLS LAST LIMIT 1`,
		projectID, name, kind,
	).Scan(&id)
	if err == nil {
		return id, nil
	}
	// Resolve user_id from the owning project.
	var userID string
	if e := r.pool.QueryRow(ctx,
		`SELECT user_id FROM projects WHERE id = $1`, projectID,
	).Scan(&userID); e != nil {
		return "", fmt.Errorf("resolve project user: %w", e)
	}
	// Insert (capped per project); tolerate a race by re-reading on
	// any error.
	e := r.pool.QueryRow(ctx,
		`INSERT INTO agents (user_id, project_id, name, kind)
		 SELECT $1, $2, $3, $4
		  WHERE (SELECT count(*) FROM agents WHERE project_id = $2 AND deleted_at IS NULL) < $5
		 RETURNING id`,
		userID, projectID, name, kind, agentsPerProjectLimit,
	).Scan(&id)
	if e == nil {
		return id, nil
	}
	err = e
	if errors.Is(e, pgx.ErrNoRows) {
		err = ErrAgentLimit
	}
	// Race: another goroutine inserted it first; re-read.
	if e := r.pool.QueryRow(ctx,
		`SELECT id FROM agents
		  WHERE deleted_at IS NULL AND project_id = $1 AND name = $2 AND kind = $3 AND host_id IS NULL
		  ORDER BY last_seen DESC NULLS LAST LIMIT 1`,
		projectID, name, kind,
	).Scan(&id); e == nil {
		return id, nil
	}
	return "", err
}

// UpdateAgentCallbackURL is a no-op retained for backward compatibility.
// The callback_url column was dropped in migration 000031; agents now communicate
// via the bidirectional gRPC stream instead of the old HTTP callback model.
func (r *EBPFRepo) UpdateAgentCallbackURL(ctx context.Context, projectID, agentID, callbackURL string) error {
	// Only update last_seen; callback_url column no longer exists.
	// Scoped by project_id as the mandatory second isolation layer.
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID)
	return err
}

// GetAgentByID returns a single agent by id including its last_seen timestamp.
// Useful for liveness checks where we need to tell "agent offline" apart from
// "agent online but no data yet". Looks up the unified `agents` table so it
// returns WAF agents as well as eBPF agents (the `ebpf_agents` view filters
// to kind='ebpf' only).
func (r *EBPFRepo) GetAgentByID(ctx context.Context, agentID string) (*EBPFAgent, error) {
	agent := &EBPFAgent{}
	err := r.pool.QueryRow(ctx,
		`SELECT id, user_id, COALESCE(project_id::text,''), name, COALESCE(kind::text,'ebpf'), last_seen, created_at
		 FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&agent.ID, &agent.UserID, &agent.ProjectID, &agent.Name, &agent.Kind, &agent.LastSeen, &agent.CreatedAt)
	if err != nil {
		return nil, err
	}
	return agent, nil
}

// GetHostIDByHostname returns the host_id of any existing agent in the same project
// with the matching hostname that has an attached host_id.
func (r *EBPFRepo) GetHostIDByHostname(ctx context.Context, projectID, hostname string) string {
	if projectID == "" || hostname == "" {
		return ""
	}
	var hostID string
	_ = r.pool.QueryRow(ctx, `
		SELECT host_id::text
		  FROM agents
		 WHERE deleted_at IS NULL AND project_id = $1 AND hostname = $2 AND host_id IS NOT NULL
		 LIMIT 1`, projectID, hostname).Scan(&hostID)
	return hostID
}

// UpsertAgentForHost returns the (id) of the agent row matching
// (host_id, kind, name); creates one on first sight. This is the hook the
// agent-auth middleware calls after validating a Host Key so the rest of
// the pipeline can keep working with a stable agent_id.
//
// Notes:
//   - `name` distinguishes multiple WAF agent processes on the same host;
//     for eBPF it is always "host-firewall".
//   - The row carries project_id + user_id denormalised from the owning
//     host so project-scoping queries stay cheap.
func (r *EBPFRepo) UpsertAgentForHost(ctx context.Context, hostID, userID, projectID, kind, name string) (string, error) {
	if name == "" {
		name = kind
	}
	// Fast path: fetch existing.
	var id string
	err := r.pool.QueryRow(ctx, `
		SELECT id FROM agents
		 WHERE deleted_at IS NULL AND host_id = $1 AND kind = $2 AND name = $3`,
		hostID, kind, name,
	).Scan(&id)
	if err == nil {
		return id, nil
	}

	// Insert (capped per project). The (host_id, kind, name) partial
	// unique index `uq_agents_host_kind_name` from migration 000014 is the
	// conflict target.
	err = r.pool.QueryRow(ctx, `
		INSERT INTO agents (user_id, project_id, host_id, name, kind)
		SELECT $1, $2, $3, $4, $5
		 WHERE (SELECT count(*) FROM agents WHERE project_id = $2 AND deleted_at IS NULL) < $6
		ON CONFLICT (host_id, kind, name) WHERE host_id IS NOT NULL AND deleted_at IS NULL
		    DO UPDATE SET name = EXCLUDED.name
		RETURNING id`,
		userID, projectID, hostID, name, kind, agentsPerProjectLimit,
	).Scan(&id)
	if err == nil {
		return id, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrAgentLimit
	}
	// Last-resort re-read in case the conflict target index isn't yet
	// present (first run before migration 000014 applied).
	reErr := r.pool.QueryRow(ctx, `
		SELECT id FROM agents
		 WHERE deleted_at IS NULL AND host_id = $1 AND kind = $2 AND name = $3`,
		hostID, kind, name,
	).Scan(&id)
	if reErr == nil {
		return id, nil
	}
	return "", err
}

// LinkAgentToHost sets host_id on an unattached agent so that ON DELETE
// CASCADE removes it when the host row is deleted.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) LinkAgentToHost(ctx context.Context, projectID, agentID, hostID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET host_id = $1 WHERE deleted_at IS NULL AND id = $2 AND host_id IS NULL AND project_id = $3`,
		hostID, agentID, projectID)
	return err
}

// SetAgentHostID unconditionally sets host_id on an agent row. Used when an
// agent (any kind) presents a host_key on connect, ensures ON DELETE CASCADE
// cleans up the agent if the host is later deleted.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) SetAgentHostID(ctx context.Context, projectID, agentID, hostID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET host_id = $1 WHERE deleted_at IS NULL AND id = $2 AND project_id = $3`,
		hostID, agentID, projectID)
	return err
}

// DeleteUnattachedAgentsByHostname removes any agent rows in the project that
// still have host_id IS NULL but whose hostname column matches the supplied
// name. Called when a host is deleted to clean up agents that registered via
// gRPC mTLS before being linked (or when linking was never done).
func (r *EBPFRepo) DeleteUnattachedAgentsByHostname(ctx context.Context, projectID, hostname string) error {
	if projectID == "" || hostname == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx,
		`DELETE FROM agents WHERE deleted_at IS NULL AND project_id = $1 AND hostname = $2 AND host_id IS NULL`,
		projectID, hostname)
	return err
}

// DeleteAgent soft-deletes an agent: it sets agents.deleted_at and
// removes the agent's configuration rows (app assignments, bundle
// generation, trace policies) in one transaction. Its telemetry --
// waf_decisions and the host event hypertables -- is left to retention
// instead of being deleted in the request: the old ON DELETE CASCADE removed
// up to 30 days of rows inside one HTTP call. Every read of agents filters
// deleted_at IS NULL, and so does every tenant join through agents, so the
// agent and its retained telemetry disappear from the dashboard at once,
// exactly as with the hard delete. Its name is free for a new agent (the
// unique indexes cover live rows only, migration 000095).
//
// Scoped by project_id (mandatory second isolation layer). Who may
// delete is decided by the caller: any project member with at least the
// "member" role, the same rule the routes enforce for every other agent
// mutation. pgx.ErrNoRows when there is no live agent to delete.
func (r *EBPFRepo) DeleteAgent(ctx context.Context, projectID, agentID string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx,
		`UPDATE agents SET deleted_at = NOW() WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	for _, q := range []string{
		`DELETE FROM waf_agent_apps WHERE agent_id = $1`,
		`DELETE FROM waf_agent_bundles WHERE agent_id = $1`,
		`DELETE FROM ebpf_trace_policies WHERE agent_id = $1`,
		// The soft delete leaves the row, so the cascade that would take the reports does not run.
		`DELETE FROM app_tls_status WHERE agent_id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, agentID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// GetAgentHostID returns the host_id linked to an agent, or "" if none.
// Used by the gRPC stream to propagate host online/offline status without
// requiring the agent to supply a host key on the command line.
func (r *EBPFRepo) GetAgentHostID(ctx context.Context, agentID string) string {
	var hostID string
	_ = r.pool.QueryRow(ctx,
		`SELECT COALESCE(host_id::text, '') FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&hostID)
	return hostID
}

// GetAgentProjectID returns the project_id for an agent, or "" if not found.
func (r *EBPFRepo) GetAgentProjectID(ctx context.Context, agentID string) string {
	var projectID string
	_ = r.pool.QueryRow(ctx,
		`SELECT COALESCE(project_id::text, '') FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&projectID)
	return projectID
}
