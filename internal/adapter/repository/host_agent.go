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
	err := inTx(ctx, r.pool, func(tx pgx.Tx) error {
		if err := claimAgentName(ctx, tx, projectID, "", kind, name); err != nil {
			return err
		}
		return tx.QueryRow(ctx,
			`INSERT INTO agents (user_id, project_id, name, kind)
			 SELECT $1, $2, $3, $4
			  WHERE (SELECT count(*) FROM agents WHERE project_id = $2 AND deleted_at IS NULL) < $5
			 RETURNING id, user_id, project_id, name, created_at`,
			userID, projectID, name, kind, agentsPerProjectLimit,
		).Scan(&agent.ID, &agent.UserID, &agent.ProjectID, &agent.Name, &agent.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAgentLimit
	}
	return agent, err
}

// hostRevokedSQL says whether a row of agents went with its revoked host. An
// agent that only its hostname links to the host did not.
const hostRevokedSQL = `(agents.host_bound IS NOT FALSE AND EXISTS (SELECT 1 FROM hosts h WHERE h.id = agents.host_id AND h.revoked_at IS NOT NULL))`

// claimAgentName holds the name in the project until tx ends. It returns
// domain.ErrEnrollAgentNameTaken when a live agent row or an enrolled credential
// has the name, other than those of the agent of that kind on hostID ("": an
// agent without a host). An agent that only its hostname links to the host is
// not the host's. The agents of a revoked host hold no name: they cannot
// connect, and a server that replaces another one takes over its name.
// A transaction that locks a host row does so before it calls this.
func claimAgentName(ctx context.Context, tx pgx.Tx, projectID, hostID, kind, name string) error {
	if err := lockAgentName(ctx, tx, projectID, name); err != nil {
		return err
	}
	var taken bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agents
		                WHERE project_id = $1 AND deleted_at IS NULL AND name = $2
		                  AND NOT `+hostRevokedSQL+`
		                  AND (host_id = NULLIF($3, '')::uuid AND host_bound IS NOT FALSE AND `+enrollAgentKindSQL+` = $4) IS NOT TRUE)
		    OR EXISTS (SELECT 1 FROM mtls_credentials
		                WHERE project_id = $1 AND agent_name = $2 AND host_id IS NOT NULL
		                  AND (host_id = NULLIF($3, '')::uuid AND agent_kind = $4) IS NOT TRUE)`,
		projectID, name, hostID, kind).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return domain.ErrEnrollAgentNameTaken
	}
	return nil
}

// lockAgentName makes other transactions on that agent name wait until tx ends.
func lockAgentName(ctx context.Context, tx pgx.Tx, projectID, name string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "agent-name:"+projectID+":"+name)
	return err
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

// ErrHostAgentLimit is the ErrAgentLimit of one host (HostAgentForHostKey).
var ErrHostAgentLimit = fmt.Errorf("%w: a host key registers at most %d host agents", ErrAgentLimit, domain.MaxEnrolledCredentialsPerHost)

// TouchAgentLastSeen updates the last_seen timestamp for an agent.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) TouchAgentLastSeen(ctx context.Context, projectID, agentID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`,
		agentID, projectID)
	return err
}

// TouchAgentLastSeenByName updates last_seen of the WAF agent of that name:
// the stream of a WAF agent has no agent_id at hand. Returns nil if no row
// matched.
func (r *EBPFRepo) TouchAgentLastSeenByName(ctx context.Context, projectID, name string) error {
	if projectID == "" || name == "" {
		return nil
	}
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW()
		  WHERE deleted_at IS NULL AND project_id = $1 AND name = $2 AND COALESCE(kind, 'waf') = 'waf'`,
		projectID, name)
	return err
}

// LookupAgentIDByName returns the id of the WAF agent of that name. The gRPC
// stream loads its bundle and stores its decisions and health with it, so a
// host agent of the same name is never returned.
func (r *EBPFRepo) LookupAgentIDByName(ctx context.Context, projectID, name string) (string, error) {
	if projectID == "" || name == "" {
		return "", nil
	}
	var id string
	err := r.pool.QueryRow(ctx,
		`SELECT id FROM agents
		  WHERE deleted_at IS NULL AND project_id = $1 AND name = $2 AND COALESCE(kind, 'waf') = 'waf'
		  ORDER BY `+hostRevokedSQL+`, last_seen DESC NULLS LAST, created_at LIMIT 1`,
		projectID, name,
	).Scan(&id)
	return id, err
}

// LookupAgentByName returns the agent_id and kind for a (project_id, name)
// pair, or ("", "", nil) when the project has no such agent.
// WAF-kind rows are preferred over eBPF rows when duplicates exist (e.g. after
// a botched migration created both), then the row on hostID ("": none known).
func (r *EBPFRepo) LookupAgentByName(ctx context.Context, projectID, name, hostID string) (id, kind string, err error) {
	if projectID == "" || name == "" {
		return "", "", nil
	}
	err = r.pool.QueryRow(ctx,
		`SELECT id, COALESCE(kind, 'waf') FROM agents
		 WHERE deleted_at IS NULL AND project_id = $1 AND name = $2
		 ORDER BY CASE WHEN COALESCE(kind,'waf') = 'waf' THEN 0 ELSE 1 END,
		          COALESCE(host_id = NULLIF($3, '')::uuid, false) DESC,
		          `+hostRevokedSQL+`,
		          last_seen DESC NULLS LAST, created_at
		 LIMIT 1`,
		projectID, name, hostID,
	).Scan(&id, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", nil
	}
	return id, kind, err
}

// UpsertUnattachedAgent returns the id of an existing unattached agent row
// for (project_id, name, kind), or creates one. Used when an eBPF agent
// connects via mTLS without a host_key; the host_id column stays NULL and
// the mTLS cert already proves project membership, so no second credential
// is required. The name of another agent is domain.ErrEnrollAgentNameTaken.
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
	return r.addAgent(ctx, "", userID, projectID, kind, name, 0)
}

// addAgent returns the id of the agent of that kind and name on hostID ("": no
// host), creating the row when the name is free (claimAgentName). hostLimit,
// when not 0, bounds the live agents of the kind on the host.
func (r *EBPFRepo) addAgent(ctx context.Context, hostID, userID, projectID, kind, name string, hostLimit int) (id string, err error) {
	err = inTx(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM hosts WHERE id = NULLIF($1, '')::uuid FOR NO KEY UPDATE`, hostID); err != nil {
			return err
		}
		nameErr := claimAgentName(ctx, tx, projectID, hostID, kind, name)
		if nameErr != nil && !errors.Is(nameErr, domain.ErrEnrollAgentNameTaken) {
			return nameErr
		}
		// A request that waited for the name finds the row the other one made.
		var onHost int
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE((SELECT id::text FROM agents
			                  WHERE deleted_at IS NULL AND project_id = $1 AND kind = $2 AND name = $3
			                    AND host_id IS NOT DISTINCT FROM NULLIF($4, '')::uuid
			                    AND (host_id IS NULL OR host_bound IS NOT FALSE) LIMIT 1), ''),
			       (SELECT count(*) FROM agents
			         WHERE deleted_at IS NULL AND host_id = NULLIF($4, '')::uuid AND kind = $2)`,
			projectID, kind, name, hostID).Scan(&id, &onHost); err != nil || id != "" {
			return err
		}
		if nameErr != nil {
			return nameErr
		}
		if hostLimit > 0 && onHost >= hostLimit {
			return ErrHostAgentLimit
		}
		var err error
		id, err = insertAgent(ctx, tx, hostID, userID, projectID, kind, name)
		return err
	})
	return id, err
}

// insertAgent inserts an agent row on hostID ("": no host), capped per project.
// The conflict target is uq_agents_host_kind_name.
func insertAgent(ctx context.Context, db dbtx, hostID, userID, projectID, kind, name string) (id string, err error) {
	err = db.QueryRow(ctx, `
		INSERT INTO agents (user_id, project_id, host_id, host_bound, name, kind)
		SELECT $1, $2, NULLIF($3, '')::uuid, $3 <> '', $4, $5
		 WHERE (SELECT count(*) FROM agents WHERE project_id = $2 AND deleted_at IS NULL) < $6
		ON CONFLICT (host_id, kind, name) WHERE host_id IS NOT NULL AND deleted_at IS NULL
		    DO UPDATE SET host_bound = true
		RETURNING id`,
		userID, projectID, hostID, name, kind, agentsPerProjectLimit,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrAgentLimit
	}
	return id, err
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

// UpsertAgentForHost returns the (id) of the agent row matching
// (host_id, kind, name); creates one on first sight. An agent name belongs to
// one host of a project: the name of any other agent is
// domain.ErrEnrollAgentNameTaken.
//
// Notes:
//   - `name` distinguishes multiple WAF agent processes on the same host;
//     for eBPF it is always "host-firewall".
//   - The row carries project_id + user_id denormalised from the owning
//     host so project-scoping queries stay cheap.
func (r *EBPFRepo) UpsertAgentForHost(ctx context.Context, hostID, userID, projectID, kind, name string) (string, error) {
	return r.upsertAgentForHost(ctx, hostID, userID, projectID, kind, name, 0)
}

// HostAgentForHostKey is UpsertAgentForHost for the host agent of a request
// that carries a host key and no certificate. A host gets as many host agents
// this way as it may enroll, then ErrHostAgentLimit.
func (r *EBPFRepo) HostAgentForHostKey(ctx context.Context, hostID, userID, projectID, name string) (string, error) {
	return r.upsertAgentForHost(ctx, hostID, userID, projectID, domain.AgentKindHost, name, domain.MaxEnrolledCredentialsPerHost)
}

func (r *EBPFRepo) upsertAgentForHost(ctx context.Context, hostID, userID, projectID, kind, name string, hostLimit int) (string, error) {
	if name == "" {
		name = kind
	}
	// Fast path: fetch existing.
	var id string
	var bound bool
	err := r.pool.QueryRow(ctx, `
		SELECT id, host_bound IS TRUE FROM agents
		 WHERE deleted_at IS NULL AND host_id = $1 AND kind = $2 AND name = $3 AND host_bound IS NOT FALSE`,
		hostID, kind, name,
	).Scan(&id, &bound)
	if err == nil && !bound {
		_, err = r.pool.Exec(ctx, `UPDATE agents SET host_bound = true WHERE deleted_at IS NULL AND id = $1 AND project_id = $2`, id, projectID)
		return id, err
	}
	if err == nil {
		return id, nil
	}
	return r.addAgent(ctx, hostID, userID, projectID, kind, name, hostLimit)
}

// LinkAgentToHost groups an unattached agent with the host its hostname names.
// That proves nothing, so it does not bind the agent to the host.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) LinkAgentToHost(ctx context.Context, projectID, agentID, hostID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET host_id = $1, host_bound = false WHERE deleted_at IS NULL AND id = $2 AND host_id IS NULL AND project_id = $3`,
		hostID, agentID, projectID)
	return err
}

// SetAgentHostID binds an agent to the host whose key it presented on connect:
// it goes with the host when that is revoked or deleted. An agent enrolled on
// another host stays there.
// Scoped by project_id as the mandatory second isolation layer.
func (r *EBPFRepo) SetAgentHostID(ctx context.Context, projectID, agentID, hostID string) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET host_id = $1, host_bound = true WHERE deleted_at IS NULL AND id = $2 AND project_id = $3
		    AND (host_id IS DISTINCT FROM $1::uuid OR host_bound IS NOT TRUE)
		    AND NOT EXISTS (SELECT 1 FROM mtls_credentials c
		                     WHERE c.project_id = $3 AND c.agent_name = agents.name AND c.host_id <> $1)`,
		hostID, agentID, projectID)
	return err
}

// MarkAgentLinked records that an agent whose way to its host is not known
// (host_bound NULL) is only linked to it: it connected without a host key. The
// row stays as it is when the agent is enrolled on that host and the connection
// is one of its old process, and when the host is revoked.
func (r *EBPFRepo) MarkAgentLinked(ctx context.Context, projectID, agentID, name string) error {
	return inTx(ctx, r.pool, func(tx pgx.Tx) error {
		// An enrollment in progress has checked the row under this lock.
		if err := lockAgentName(ctx, tx, projectID, name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			UPDATE agents SET host_bound = false
			 WHERE deleted_at IS NULL AND id = $1 AND project_id = $2 AND host_id IS NOT NULL AND host_bound IS NULL
			   AND NOT `+hostRevokedSQL+`
			   AND NOT EXISTS (SELECT 1 FROM mtls_credentials c
			                    WHERE c.project_id = $2 AND c.host_id = agents.host_id AND c.agent_name = agents.name
			                      AND c.agent_kind = `+enrollAgentKindSQL+`)`,
			agentID, projectID)
		return err
	})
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

// AgentHost returns the host an agent is linked to ("" for none) and whether it
// is bound to it, nil when that is not known (migration 000148).
func (r *EBPFRepo) AgentHost(ctx context.Context, agentID string) (hostID string, bound *bool, err error) {
	err = r.pool.QueryRow(ctx,
		`SELECT COALESCE(host_id::text, ''), host_bound FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&hostID, &bound)
	return hostID, bound, err
}

// BoundAgentIDs lists the live agents bound to a host.
func (r *EBPFRepo) BoundAgentIDs(ctx context.Context, projectID, hostID string) ([]string, error) {
	rows, err := r.pool.Query(ctx,
		`SELECT id::text FROM agents WHERE deleted_at IS NULL AND project_id = $1 AND host_id = $2 AND host_bound`, projectID, hostID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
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
