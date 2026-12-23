package repository

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// An event older than its table keeps is not written: retention would delete it, and each old day of
// event time is a chunk of its own.

// runRetentionReader keeps the two event tables' retention current.
func (s *HostEventStore) runRetentionReader() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.readRetention()
		select {
		case <-s.stop:
			return
		case <-ticker.C:
		}
	}
}

// readRetention takes the longest of each table's default, saved and installed retention, so that it
// is never shorter than what the table really keeps.
func (s *HostEventStore) readRetention() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for table, keep := range map[string]*atomic.Int32{"host_security_events": &s.secKeepDays, "host_enforcement_events": &s.enfKeepDays} {
		var saved int
		if err := s.pool.QueryRow(ctx, `SELECT COALESCE((SELECT (value->'tables'->>$1)::int FROM system_settings WHERE key = $2), 0)`,
			table, domain.RetentionSettingsKey).Scan(&saved); err != nil {
			continue // keep what was read before
		}
		t, _ := domain.RetentionTableByName(table)
		days := max(t.DefaultDays, saved)
		// A plain PostgreSQL has no jobs view: the error means there is no policy.
		if pol, err := (&StorageRepo{pool: s.pool}).retentionPolicy(ctx, table); err == nil && pol.Exists {
			days = max(days, int(pol.DropAfter/(24*time.Hour)))
		}
		keep.Store(int32(min(days, domain.RetentionMaxDays))) //nolint:gosec // at most RetentionMaxDays
	}
}

// oldestKept is the oldest event time still written, the zero time when the retention is not known.
// The day added is the chunk that retention has not dropped yet.
func oldestKept(days *atomic.Int32) time.Time {
	d := int(days.Load())
	if d == 0 {
		return time.Time{}
	}
	return time.Now().AddDate(0, 0, -d-1)
}

func expired(event, oldest time.Time) bool { return !event.IsZero() && event.Before(oldest) }
