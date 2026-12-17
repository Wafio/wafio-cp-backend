package repository

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

func (r *EBPFRepo) InsertStatus(ctx context.Context, projectID, agentID string, payload json.RawMessage) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_status_json=$1, last_state_at=NOW() WHERE deleted_at IS NULL AND id=$2 AND project_id=$3`,
		[]byte(payload), agentID, projectID,
	)
	if err != nil && r.store != nil {
		r.store.writeFailed(agentID)
	}
	return err
}

func (r *EBPFRepo) LatestStatus(ctx context.Context, agentID string) (json.RawMessage, time.Time, error) {
	var payload []byte
	var stateAt time.Time
	err := r.pool.QueryRow(ctx,
		`SELECT last_status_json, COALESCE(last_state_at, NOW()) FROM agents WHERE deleted_at IS NULL AND id=$1`, agentID,
	).Scan(&payload, &stateAt)
	if err != nil {
		return nil, time.Time{}, err
	}
	return json.RawMessage(payload), stateAt, nil
}

// BatchLatestStatus fetches the most-recent status payload for each agent in
// one query instead of N round-trips. Reads from PostgreSQL agents.last_status_json
// for O(1) PK lookup.
func (r *EBPFRepo) BatchLatestStatus(ctx context.Context, agentIDs []string) (map[string]json.RawMessage, error) {
	if len(agentIDs) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	rows, err := r.pool.Query(ctx,
		`SELECT id, last_status_json FROM agents WHERE deleted_at IS NULL AND id = ANY($1) AND last_status_json IS NOT NULL`,
		agentIDs,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]json.RawMessage, len(agentIDs))
	for rows.Next() {
		var id string
		var payload []byte
		if e := rows.Scan(&id, &payload); e == nil && len(payload) > 0 {
			out[id] = json.RawMessage(payload)
		}
	}
	return out, rows.Err()
}

// EBPFMetricsRow is defined in domain; the alias keeps this package's API.
type EBPFMetricsRow = domain.EBPFMetricsRow

func (r *EBPFRepo) InsertMetrics(ctx context.Context, projectID, agentID string, m *EBPFMetricsRow) error {
	if m.RecordedAt.IsZero() {
		m.RecordedAt = time.Now()
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if _, err = r.pool.Exec(ctx, `UPDATE agents SET last_metrics_json=$1,last_state_at=NOW() WHERE deleted_at IS NULL AND id=$2 AND project_id=$3`, raw, agentID, projectID); err != nil {
		if r.store != nil {
			r.store.writeFailed(agentID)
		}
		return err
	}
	if r.store != nil {
		r.store.setLatestMetrics(r.projectTenant(ctx, projectID), agentID, m)
	}
	return nil
}

func (r *EBPFRepo) LatestMetrics(ctx context.Context, agentID string) (*EBPFMetricsRow, error) {
	// Hot path: in-memory cache (no DB round-trip).
	if r.store != nil {
		if m, ok := r.store.GetLatestMetrics(agentID); ok {
			return m, nil
		}
	}
	// Cold start fallback: read from PostgreSQL.
	var raw []byte
	if err := r.pool.QueryRow(ctx,
		`SELECT last_metrics_json FROM agents WHERE deleted_at IS NULL AND id=$1`, agentID,
	).Scan(&raw); err != nil || len(raw) == 0 {
		return nil, pgx.ErrNoRows
	}
	var m EBPFMetricsRow
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// AggregateMetrics sums the latest metrics snapshots across multiple agents.
// Reads from PostgreSQL agents.last_metrics_json for O(1) PK lookup.
// Returns nil if no agent has metrics yet.
func (r *EBPFRepo) AggregateMetrics(ctx context.Context, agentIDs []string) (*EBPFMetricsRow, error) {
	if len(agentIDs) == 0 {
		return nil, nil
	}
	rows, err := r.pool.Query(ctx,
		`SELECT id, last_metrics_json FROM agents WHERE deleted_at IS NULL AND id = ANY($1) AND last_metrics_json IS NOT NULL`,
		agentIDs,
	)
	if err != nil {
		// Was `if err != nil || rows == nil { return nil, nil }`, which
		// swallowed every query failure and reported it as "no metrics yet".
		// The rows == nil half was dead: pgx never returns a nil Rows with a
		// nil error.
		return nil, err
	}
	defer rows.Close()
	var agg EBPFMetricsRow
	found := false
	for rows.Next() {
		var id string
		var payload []byte
		if e := rows.Scan(&id, &payload); e != nil || len(payload) == 0 {
			continue
		}
		var m EBPFMetricsRow
		if e := json.Unmarshal(payload, &m); e != nil {
			continue
		}
		found = true
		agg.RxPackets += m.RxPackets
		agg.RxBytes += m.RxBytes
		agg.TxPackets += m.TxPackets
		agg.TxBytes += m.TxBytes
		agg.DroppedPackets += m.DroppedPackets
		agg.DroppedBytes += m.DroppedBytes
		agg.WouldDropPackets += m.WouldDropPackets
		agg.WouldDropBytes += m.WouldDropBytes
		agg.StateTableFull += m.StateTableFull
		agg.PacketParseFailures += m.PacketParseFailures
		agg.RatelimitedPackets += m.RatelimitedPackets
		agg.SynfloodDrops += m.SynfloodDrops
		agg.BlocklistDrops += m.BlocklistDrops
		agg.AllowlistPasses += m.AllowlistPasses
		agg.GeoblockDrops += m.GeoblockDrops
		agg.ConntrackEntries += m.ConntrackEntries
		agg.PortScanDrops += m.PortScanDrops
		agg.PortPolicyDrops += m.PortPolicyDrops
		agg.EgressIPDrops += m.EgressIPDrops
		agg.PPS += m.PPS
		agg.BPS += m.BPS
		agg.DropRatePct += m.DropRatePct
		if m.RecordedAt.After(agg.RecordedAt) {
			agg.RecordedAt = m.RecordedAt
		}
	}
	if rows.Err() != nil || !found {
		return nil, rows.Err()
	}
	return &agg, nil
}
