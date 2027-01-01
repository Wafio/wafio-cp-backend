package repository

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrAgentNoConnectionLimit refuses a connection limit for a WAF agent whose host information does
// not report one: it is too old to apply the number.
var ErrAgentNoConnectionLimit = errors.New("the agent does not support a connection limit")

// ConnectionLimitChange is what SetAgentConnectionLimit replaced.
type ConnectionLimitChange struct {
	AgentName string
	// From is the number stored before; nil was automatic.
	From *int
	// Automatic is what automatic gives on the agent's server, as it last reported; 0 = not known.
	Automatic int64
}

// SetAgentConnectionLimit stores the connection limit of a WAF agent (nil = automatic) and raises the
// generation of its bundle in the same transaction. An agent that is not a live WAF agent of the
// project is pgx.ErrNoRows.
func (r *WAFRepo) SetAgentConnectionLimit(ctx context.Context, projectID, agentID string, limit *int) (ConnectionLimitChange, error) {
	var change ConnectionLimitChange
	err := admitted(ctx, r.pool, r.gate, projectID, "", func(tx pgx.Tx) error {
		var tooOld bool
		var reported []byte
		if err := tx.QueryRow(ctx, `SELECT name, max_connections,
		       host_info IS NOT NULL AND NOT host_info ? 'connection_limit', host_info->'connection_limit'
		  FROM agents WHERE id = $1 AND project_id = $2 AND kind = 'waf' AND deleted_at IS NULL FOR UPDATE`,
			agentID, projectID).Scan(&change.AgentName, &change.From, &tooOld, &reported); err != nil {
			return err
		}
		if tooOld {
			return ErrAgentNoConnectionLimit
		}
		var report struct {
			Automatic int64 `json:"automatic"`
		}
		// Agent-sent JSON: what cannot be read is not known.
		if json.Unmarshal(reported, &report) == nil && report.Automatic > 0 {
			change.Automatic = report.Automatic
		}
		if _, err := tx.Exec(ctx, `UPDATE agents SET max_connections = $3 WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL`,
			agentID, projectID, limit); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO waf_agent_bundles (agent_id, generation, updated_at) VALUES ($1, 1, NOW())
		ON CONFLICT (agent_id) DO UPDATE SET generation = waf_agent_bundles.generation + 1, updated_at = NOW()`,
			agentID)
		return err
	})
	return change, err
}

// GetAgentConnectionLimit returns the connection limit set for the agent, nil for automatic.
func (r *WAFRepo) GetAgentConnectionLimit(ctx context.Context, projectID, agentID string) (*int, error) {
	var limit *int
	err := bundleReader(ctx, r.pool).QueryRow(ctx,
		`SELECT max_connections FROM agents WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL`,
		agentID, projectID).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return limit, err
}
