package repository

import (
	"context"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// EBPFEventRow is defined in domain; the alias keeps this package's API.
type EBPFEventRow = domain.EBPFEventRow

func (r *EBPFRepo) InsertEvents(ctx context.Context, agentID string, events []EBPFEventRow) error {
	if len(events) == 0 || r.store == nil {
		return nil
	}
	docs := make([]fwEventInMem, len(events))
	for i, e := range events {
		ts := e.EventTime.Unix()
		if ts <= 0 {
			ts = time.Now().Unix()
		}
		docs[i] = fwEventInMem{
			Ts:       ts,
			SrcIP:    e.SrcIP,
			DstIP:    e.DstIP,
			SrcPort:  e.SrcPort,
			DstPort:  e.DstPort,
			Proto:    e.Proto,
			Action:   e.Action,
			Reason:   e.Reason,
			TCPFlags: e.TCPFlags,
			PktLen:   e.PktLen,
			RuleID:   e.RuleID,
		}
	}
	r.store.insertFirewallEvents(r.agentTenant(ctx, agentID), agentID, docs)
	return nil
}

func (r *EBPFRepo) RecentEvents(ctx context.Context, agentID string, limit int) ([]EBPFEventRow, error) {
	if r.store == nil {
		return nil, nil
	}
	docs := r.store.RecentFirewallEventsAll(agentID, limit)
	out := make([]EBPFEventRow, len(docs))
	for i, d := range docs {
		out[i] = EBPFEventRow{
			SrcIP:     d.SrcIP,
			DstIP:     d.DstIP,
			SrcPort:   d.SrcPort,
			DstPort:   d.DstPort,
			Proto:     d.Proto,
			Action:    d.Action,
			Reason:    d.Reason,
			TCPFlags:  d.TCPFlags,
			PktLen:    d.PktLen,
			RuleID:    d.RuleID,
			EventTime: time.Unix(d.Ts, 0).UTC(),
		}
	}
	return out, nil
}

// RecentEventsSince returns events newer than the given time (for SSE delta streaming).
// Uses the in-memory ring buffer — the hot SSE path never queries the database.
func (r *EBPFRepo) RecentEventsSince(ctx context.Context, agentID string, since time.Time, limit int) ([]EBPFEventRow, error) {
	if r.store == nil {
		return nil, nil
	}
	docs := r.store.RecentFirewallEventsSince(agentID, since.Unix(), limit)
	out := make([]EBPFEventRow, len(docs))
	for i, d := range docs {
		out[i] = EBPFEventRow{
			SrcIP:     d.SrcIP,
			DstIP:     d.DstIP,
			SrcPort:   d.SrcPort,
			DstPort:   d.DstPort,
			Proto:     d.Proto,
			Action:    d.Action,
			Reason:    d.Reason,
			TCPFlags:  d.TCPFlags,
			PktLen:    d.PktLen,
			RuleID:    d.RuleID,
			EventTime: time.Unix(d.Ts, 0).UTC(),
		}
	}
	return out, nil
}

// EBPFConnectionRow is defined in domain; the alias keeps this package's API.
type EBPFConnectionRow = domain.EBPFConnectionRow

func (r *EBPFRepo) InsertConnections(ctx context.Context, agentID string, conns []EBPFConnectionRow) error {
	if len(conns) == 0 || r.store == nil {
		return nil
	}
	// Returning nil regardless meant a failed write was reported to the caller
	// as a success. The same shape as the swallowed error in AggregateMetrics:
	// the data is gone and nothing upstream can tell.
	return r.store.SaveConnectionsSnapshot(ctx, agentID, conns)
}

func (r *EBPFRepo) ListConnections(ctx context.Context, agentID string, limit int) ([]EBPFConnectionRow, error) {
	if r.store == nil {
		return nil, nil
	}
	return r.store.LoadConnectionsSnapshot(ctx, agentID)
}

// EBPFBandwidthRow is defined in domain; the alias keeps this package's API.
type EBPFBandwidthRow = domain.EBPFBandwidthRow

func (r *EBPFRepo) InsertBandwidth(ctx context.Context, agentID string, entries []EBPFBandwidthRow) error {
	if len(entries) == 0 || r.store == nil {
		return nil
	}
	return r.store.SaveBandwidthSnapshot(ctx, agentID, entries)
}

func (r *EBPFRepo) ListBandwidth(ctx context.Context, agentID string, limit int) ([]EBPFBandwidthRow, error) {
	if r.store == nil {
		return nil, nil
	}
	return r.store.LoadBandwidthSnapshot(ctx, agentID)
}

// RecentEventsMulti returns merged firewall events from multiple agents, ordered by time DESC.
// Reads from the in-memory ring buffer — no database round-trip.
func (r *EBPFRepo) RecentEventsMulti(ctx context.Context, agentIDs []string, limit int) ([]EBPFEventRow, error) {
	if len(agentIDs) == 0 || r.store == nil {
		return nil, nil
	}
	docs := r.store.RecentFirewallEventsMultiRing(agentIDs, limit)
	out := make([]EBPFEventRow, len(docs))
	for i, d := range docs {
		out[i] = EBPFEventRow{
			SrcIP:     d.SrcIP,
			DstIP:     d.DstIP,
			SrcPort:   d.SrcPort,
			DstPort:   d.DstPort,
			Proto:     d.Proto,
			Action:    d.Action,
			Reason:    d.Reason,
			TCPFlags:  d.TCPFlags,
			PktLen:    d.PktLen,
			RuleID:    d.RuleID,
			EventTime: time.Unix(d.Ts, 0).UTC(),
		}
	}
	return out, nil
}
