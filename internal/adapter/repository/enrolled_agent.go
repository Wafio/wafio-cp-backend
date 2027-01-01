package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// ErrAgentNameConflict: the agent name is used in the project by another
// agent row of the same kind, and which of them the enrolled identity is
// cannot be told (BindEnrolledAgent).
var ErrAgentNameConflict = errors.New("agent name used by another agent of the project")

// BindEnrolledAgent resolves the agent row a host-bound credential (migration
// 000108) connects as: the row of that kind and name on hostID, or a new row
// under the host when the project has no agent of that kind and name. A row on
// another host, on no host or linked to hostID by its hostname only is never
// adopted: it may belong to another machine and carries that agent's WAF bundle.
//
// A host agent that has its own row keeps it whatever other rows have the name:
// enrollment gave it the name while it was free, and its stream goes by the id
// of the row. A WAF agent is looked up by name after Hello, so a second WAF
// agent of the name is ErrAgentNameConflict. So is another row of the name when
// the identity has none, since that may be its own row on another host. kind is
// "host" (matches the legacy "ebpf" rows too) or "waf". Scoped by project_id.
func (r *EBPFRepo) BindEnrolledAgent(ctx context.Context, projectID, hostID, kind, name string) (string, error) {
	var own string
	var bound bool
	var others int
	if err := r.pool.QueryRow(ctx, `
		SELECT COALESCE(max(id::text) FILTER (WHERE host_id = $3 AND host_bound IS NOT FALSE), ''),
		       COALESCE(bool_and(host_bound IS TRUE) FILTER (WHERE host_id = $3 AND host_bound IS NOT FALSE), false),
		       count(*) FILTER (WHERE (host_id = $3 AND host_bound IS NOT FALSE) IS NOT TRUE)
		  FROM agents
		 WHERE project_id = $1 AND deleted_at IS NULL AND name = $2
		   AND `+enrollAgentKindSQL+` = $4 AND NOT `+hostRevokedSQL,
		projectID, name, hostID, kind).Scan(&own, &bound, &others); err != nil {
		return "", err
	}
	if others > 0 && (own == "" || kind == domain.AgentKindWAF) {
		return "", ErrAgentNameConflict
	}
	if own != "" {
		if !bound {
			return own, r.SetAgentHostID(ctx, projectID, own, hostID)
		}
		return own, nil
	}
	var userID string
	err := r.pool.QueryRow(ctx,
		`SELECT user_id FROM hosts WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL`,
		hostID, projectID).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrHostKeyInvalid
	}
	if err != nil {
		return "", err
	}
	return insertAgent(ctx, r.pool, hostID, userID, projectID, kind, name)
}
