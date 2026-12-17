package repository

import (
	"context"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// FirewallTopIPRow is defined in domain; the alias keeps this package's API.
type FirewallTopIPRow = domain.FirewallTopIPRow

// FirewallDropsSummaryRange returns drop summary filtered by time range.
func (r *EBPFRepo) FirewallDropsSummaryRange(ctx context.Context, agentIDs []string, sinceTs, beforeTs int64) (map[string]int64, error) {
	if r.store == nil || len(agentIDs) == 0 {
		return map[string]int64{}, nil
	}
	return r.store.QueryFWFeatureDropsSummaryRange(ctx, agentIDs, sinceTs, beforeTs)
}

// FirewallPeakHours returns attack count per hour of day (UTC).
func (r *EBPFRepo) FirewallPeakHours(ctx context.Context, agentIDs []string, sinceTs int64) ([24]int64, error) {
	var out [24]int64
	if r.store == nil || len(agentIDs) == 0 {
		return out, nil
	}
	return r.store.QueryFWFeaturePeakHours(ctx, agentIDs, sinceTs)
}

// FirewallTopIPsRange returns top attacker IPs filtered by time range.
func (r *EBPFRepo) FirewallTopIPsRange(ctx context.Context, agentIDs []string, sinceTs int64, limit int) ([]FirewallTopIPRow, error) {
	if r.store == nil || len(agentIDs) == 0 {
		return nil, nil
	}
	entries, err := r.store.QueryFWFeatureTopIPsRange(ctx, agentIDs, sinceTs, limit)
	if err != nil {
		return nil, err
	}
	out := make([]FirewallTopIPRow, len(entries))
	for i, e := range entries {
		out[i] = FirewallTopIPRow{
			SrcIP:      e.SrcIP,
			Blocklist:  e.Blocklist,
			RateLimit:  e.RateLimit,
			SynFlood:   e.SynFlood,
			GeoBlock:   e.GeoBlock,
			PortScan:   e.PortScan,
			PortPolicy: e.PortPolicy,
			Other:      e.Other,
			Total:      e.Total,
		}
	}
	return out, nil
}

// FirewallUniqueIPCount returns distinct IP count in time range.
func (r *EBPFRepo) FirewallUniqueIPCount(ctx context.Context, agentIDs []string, sinceTs int64) (int64, error) {
	if r.store == nil || len(agentIDs) == 0 {
		return 0, nil
	}
	return r.store.QueryFWFeatureUniqueIPCount(ctx, agentIDs, sinceTs)
}

// FirewallDropsSummaryByMinutes returns drop counts per reason for the last sinceMinutes minutes.
func (r *EBPFRepo) FirewallDropsSummaryByMinutes(ctx context.Context, agentIDs []string, sinceMinutes int) (map[string]int64, error) {
	if r.store == nil || len(agentIDs) == 0 {
		return map[string]int64{}, nil
	}
	sinceTs := time.Now().Unix() - int64(sinceMinutes)*60
	return r.store.QueryFWFeatureDropsSummaryRange(ctx, agentIDs, sinceTs, 0)
}
