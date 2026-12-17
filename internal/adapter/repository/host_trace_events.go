package repository

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// TraceEventRow is defined in domain; the alias keeps this package's API.
type TraceEventRow = domain.TraceEventRow

func (r *EBPFRepo) InsertTraceEvents(ctx context.Context, agentID string, events []TraceEventRow) error {
	if len(events) == 0 {
		return nil
	}
	if r.store != nil {
		if err := r.store.InsertSecurityEvents(agentID, events); err != nil {
			return err
		}
	}
	if r.eventCache != nil {
		r.eventCache.push(r.agentTenant(ctx, agentID), agentID, events)
	}
	return nil
}

func (r *EBPFRepo) RecentTraceEvents(ctx context.Context, agentID string, limit int) ([]TraceEventRow, error) {
	if r.eventCache != nil {
		if rows, ok := r.eventCache.recent(agentID, limit); ok {
			return rows, nil
		}
	}
	if r.store != nil {
		return r.store.QuerySecurityEvents(ctx, agentID, limit)
	}
	return nil, nil
}

// RecentTraceEventsByCategory returns recent events filtered by a specific category.
func (r *EBPFRepo) RecentTraceEventsByCategory(ctx context.Context, agentID, category string, limit int) ([]TraceEventRow, error) {
	if r.store == nil {
		return nil, nil
	}
	return r.store.QuerySecurityEventsByCategory(ctx, agentID, category, limit)
}

func (r *EBPFRepo) RecentTraceEventsSince(ctx context.Context, agentID string, since time.Time, limit int, minSeverity ...int) ([]TraceEventRow, error) {
	minSev := 0
	if len(minSeverity) > 0 {
		minSev = minSeverity[0]
	}
	if r.eventCache != nil && minSev == 0 {
		// Unfiltered queries: use the in-memory cache for hot-path SSE reads.
		if rows, ok := r.eventCache.since(agentID, since, limit); ok {
			return rows, nil
		}
	}
	if r.store != nil {
		return r.store.QuerySecurityEventsSince(ctx, agentID, since, limit, minSev)
	}
	return nil, nil
}

func (r *EBPFRepo) InsertTraceStats(ctx context.Context, projectID, agentID string, payload json.RawMessage) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE agents SET last_trace_stats_json=$1, last_state_at=NOW() WHERE deleted_at IS NULL AND id=$2 AND project_id=$3`,
		[]byte(payload), agentID, projectID,
	)
	if err != nil && r.store != nil {
		r.store.writeFailed(agentID)
	}
	return err
}

func (r *EBPFRepo) LatestTraceStats(ctx context.Context, agentID string) (json.RawMessage, time.Time, error) {
	var raw []byte
	var stateAt time.Time
	err := r.pool.QueryRow(ctx,
		`SELECT last_trace_stats_json, COALESCE(last_state_at, NOW()) FROM agents WHERE deleted_at IS NULL AND id=$1`, agentID,
	).Scan(&raw, &stateAt)
	if err != nil {
		return nil, time.Time{}, err
	}
	return json.RawMessage(raw), stateAt, nil
}

// BatchLatestTraceStats fetches the most-recent trace-stats payload for each
// agent in one query. Reads from PostgreSQL agents.last_trace_stats_json
// for O(1) PK lookup.
func (r *EBPFRepo) BatchLatestTraceStats(ctx context.Context, agentIDs []string) (map[string]json.RawMessage, error) {
	if len(agentIDs) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	rows, err := r.pool.Query(ctx,
		`SELECT id, last_trace_stats_json FROM agents WHERE deleted_at IS NULL AND id = ANY($1) AND last_trace_stats_json IS NOT NULL`,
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

// AdjustedSeverityStats returns severity counts from host_sec_features for the
// given agent over the specified window. sinceMinutes=0 means all time.
func (r *EBPFRepo) AdjustedSeverityStats(ctx context.Context, agentID string, sinceMinutes int) (map[string]int64, int64, error) {
	if r.store == nil {
		return map[string]int64{}, 0, nil
	}
	return r.store.QuerySecFeatureSeverityCounts(ctx, agentID, sinceMinutes)
}

// EnforcementLogRow is defined in domain; the alias keeps this package's API.
type EnforcementLogRow = domain.EnforcementLogRow

func (r *EBPFRepo) InsertEnforcementLog(ctx context.Context, agentID string, entries []EnforcementLogRow) error {
	if len(entries) == 0 || r.store == nil {
		return nil
	}
	if err := r.store.InsertEnforcementEntries(agentID, entries); err != nil {
		return err
	}
	r.enfLive.push(r.agentTenant(ctx, agentID), agentID, entries, enforcementRowBytes)
	return nil
}

func (r *EBPFRepo) RecentEnforcementLog(ctx context.Context, agentID string, limit int) ([]EnforcementLogRow, error) {
	if r.store == nil {
		return nil, nil
	}
	return r.store.QueryEnforcementLog(ctx, agentID, limit)
}

func (r *EBPFRepo) RecentEnforcementLogSince(ctx context.Context, agentID string, since time.Time, limit int) ([]EnforcementLogRow, error) {
	if r.store == nil {
		return nil, nil
	}
	return r.store.QueryEnforcementLogSince(ctx, agentID, since, limit)
}

// ClearEnforcementLog deletes all enforcement log entries for an agent.
func (r *EBPFRepo) ClearEnforcementLog(ctx context.Context, agentID string) error {
	if r.store == nil {
		return nil
	}
	return r.store.DeleteEnforcementLog(ctx, agentID)
}

// RecentTraceEventsMulti returns merged trace events from multiple agents, ordered by time DESC.
// minSeverity is numeric (0=info, 1=low, 2=medium, 3=high, 4=critical).
func (r *EBPFRepo) RecentTraceEventsMulti(ctx context.Context, agentIDs []string, minSeverity int, limit int) ([]TraceEventRow, error) {
	if len(agentIDs) == 0 || r.store == nil {
		return nil, nil
	}
	return r.store.QuerySecurityEventsMulti(ctx, agentIDs, minSeverity, limit)
}

// AggregateTraceStats sums trace severity/event counts across multiple agents.
// Returns a merged JSON payload matching the TraceStats shape.
func (r *EBPFRepo) AggregateTraceStats(ctx context.Context, agentIDs []string) (json.RawMessage, error) {
	if len(agentIDs) == 0 {
		return json.Marshal(map[string]any{})
	}
	type statsShape struct {
		TotalEvents int64            `json:"total_events"`
		EventCounts map[string]int64 `json:"event_counts"`
		BySeverity  map[string]int64 `json:"by_severity"`
		ByCategory  map[string]int64 `json:"by_category"`
		BufferUsed  int64            `json:"buffer_used"`
		BufferTotal int64            `json:"buffer_total"`
		UptimeMS    int64            `json:"uptime_ms"`
	}
	agg := statsShape{
		EventCounts: map[string]int64{},
		BySeverity:  map[string]int64{},
		ByCategory:  map[string]int64{},
	}
	// Batch fetch all trace stats in one query.
	payloads, err := r.BatchLatestTraceStats(ctx, agentIDs)
	if err != nil {
		return json.Marshal(map[string]any{})
	}
	found := false
	for _, payload := range payloads {
		if len(payload) == 0 {
			continue
		}
		var s statsShape
		if err := json.Unmarshal(payload, &s); err != nil {
			continue
		}
		found = true
		agg.TotalEvents += s.TotalEvents
		agg.BufferUsed += s.BufferUsed
		agg.BufferTotal += s.BufferTotal
		if s.UptimeMS > agg.UptimeMS {
			agg.UptimeMS = s.UptimeMS
		}
		for k, v := range s.EventCounts {
			agg.EventCounts[k] += v
		}
		for k, v := range s.BySeverity {
			agg.BySeverity[k] += v
		}
		for k, v := range s.ByCategory {
			agg.ByCategory[k] += v
		}
	}
	if !found {
		return json.Marshal(map[string]any{})
	}
	return json.Marshal(agg)
}

// AggregateTraceStatsSince returns time-windowed severity/category counts from
// host_sec_features (feature store). sinceMinutes=0 falls back to the push-payload
// stats (AggregateTraceStats). The two feature queries run concurrently.
func (r *EBPFRepo) AggregateTraceStatsSince(ctx context.Context, agentIDs []string, sinceMinutes int) (json.RawMessage, error) {
	if len(agentIDs) == 0 {
		return json.Marshal(map[string]any{})
	}
	if r.store == nil || sinceMinutes <= 0 {
		return r.AggregateTraceStats(ctx, agentIDs)
	}

	var (
		bySeverity map[string]int64
		total      int64
		sevErr     error
		byCategory map[string]int64
	)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bySeverity, total, sevErr = r.store.QuerySecFeatureSeverityCountsMulti(ctx, agentIDs, sinceMinutes)
	}()
	go func() {
		defer wg.Done()
		byCategory, _ = r.store.QuerySecFeatureCategoriesMulti(ctx, agentIDs, sinceMinutes)
	}()
	wg.Wait()

	if sevErr != nil {
		// Fallback to push-payload stats on feature query error.
		return r.AggregateTraceStats(ctx, agentIDs)
	}
	if byCategory == nil {
		byCategory = map[string]int64{}
	}
	type statsShape struct {
		TotalEvents int64            `json:"total_events"`
		BySeverity  map[string]int64 `json:"by_severity"`
		EventCounts map[string]int64 `json:"event_counts"`
		ByCategory  map[string]int64 `json:"by_category"`
	}
	out := statsShape{
		TotalEvents: total,
		BySeverity:  bySeverity,
		EventCounts: map[string]int64{},
		ByCategory:  byCategory,
	}
	return json.Marshal(out)
}
