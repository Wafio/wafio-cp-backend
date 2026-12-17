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
