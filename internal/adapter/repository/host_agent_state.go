package repository

import (
	"context"
	"encoding/json"
)

// GetDesiredState returns the stored desired_state JSON blob for an agent.
func (r *EBPFRepo) GetDesiredState(ctx context.Context, agentID string) (json.RawMessage, error) {
	var raw json.RawMessage
	err := r.pool.QueryRow(ctx,
		`SELECT COALESCE(desired_state, '{}') FROM agents WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&raw)
	if err != nil {
		return json.RawMessage("{}"), err
	}
	return raw, nil
}

// GetDesiredPortPolicies returns the port policy parts of the stored state only: a status read
// needs no more, and parsing large IP lists for every frame is slow.
func (r *EBPFRepo) GetDesiredPortPolicies(ctx context.Context, agentID string) (json.RawMessage, error) {
	var raw json.RawMessage
	err := r.pool.QueryRow(ctx,
		// jsonb_to_record reads the stored value once; a -> per key reads it once each.
		`SELECT jsonb_build_object('port_policy_config', p.port_policy_config, 'port_policies', p.port_policies)
		 FROM agents, jsonb_to_record(desired_state) AS p(port_policy_config jsonb, port_policies jsonb)
		 WHERE deleted_at IS NULL AND id = $1`, agentID,
	).Scan(&raw)
	return raw, err
}

// SetDesiredState updates telemetry hit-count bookkeeping only. The caller must
// preserve _revision; a concurrent configuration commit prevents stale overwrite.
func (r *EBPFRepo) SetDesiredState(ctx context.Context, projectID, agentID string, state json.RawMessage) error {
	revision, err := DesiredStateRevision(state)
	if err != nil {
		return err
	}
	result, err := r.pool.Exec(ctx, `UPDATE agents SET desired_state=$1 WHERE deleted_at IS NULL AND id=$2 AND project_id=$3 AND COALESCE((desired_state->>'_revision')::bigint,0)=$4`, state, agentID, projectID, revision)
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return ErrDesiredStateConflict
	}
	return nil
}
