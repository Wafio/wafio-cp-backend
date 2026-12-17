package application

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

type tableViewCase struct {
	name  string
	ts    domain.TimescaleInfo
	st    domain.TableStorageStats
	saved map[string]int
	// pass is the last control-plane run of the table; notBefore holds the first run back.
	pass      *retentionPass
	notBefore time.Time
}

func tableViewCases(now time.Time, tb domain.RetentionTable) []tableViewCase {
	day := func(d int) time.Time { return time.Date(2026, 10, 17-d, 0, 0, 0, 0, time.UTC) }
	hyper := domain.TableStorageStats{
		Exists: true, Hypertable: true, TotalBytes: 5000,
		CompressionEnabled: true, CompressAfter: 36 * time.Hour, CompressedChunks: 2, BeforeBytes: 600, AfterBytes: 100,
		Chunks: []domain.StorageChunk{
			{Start: day(3), End: day(2), Compressed: true, Bytes: 100},
			{Start: day(2), End: day(1), Compressed: true, Bytes: 100},
			{Start: day(1), End: day(0), Compressed: false, Bytes: 600},
		},
		Retention: domain.RetentionPolicy{Exists: true, Scheduled: true, DropAfter: 30 * 24 * time.Hour, LastSuccess: &now},
	}
	noCompression := hyper
	noCompression.CompressionEnabled = false
	noCompression.Chunks = nil
	oldest := day(9)
	plain := domain.TableStorageStats{Exists: true, TotalBytes: 77, OldestRow: &oldest}
	ranAt := day(0)
	apache := domain.TimescaleInfo{Installed: true, Version: "2.30.1", License: "apache"}
	old := domain.TimescaleInfo{Installed: true, Version: "1.7.4", License: "timescale"}
	return []tableViewCase{
		{name: "policy, healthy, compressed", ts: tsCommunity, st: hyper},
		{name: "policy, saved retention", ts: tsCommunity, st: hyper, saved: map[string]int{tb.Name: 60}},
		{name: "policy, saved retention drifted", ts: tsCommunity, st: hyper, saved: map[string]int{tb.Name: 45}},
		{name: "policy, saved retention out of range", ts: tsCommunity, st: hyper, saved: map[string]int{tb.Name: 100000}},
		{name: "policy, no chunks, no compression", ts: tsCommunity, st: noCompression},
		{name: "drop chunks, never ran, held back", ts: apache, st: hyper, notBefore: now.Add(30 * time.Minute)},
		{name: "drop chunks, ran", ts: apache, st: hyper, pass: &retentionPass{At: ranAt, Deleted: 12}, saved: map[string]int{tb.Name: 20}},
		{name: "drop chunks, last run failed", ts: apache, st: hyper, pass: &retentionPass{At: ranAt, Failed: true}},
		{name: "drop chunks, saved out of range", ts: apache, st: hyper, saved: map[string]int{tb.Name: 1}},
		{name: "plain table, ran", ts: tsCommunity, st: plain, pass: &retentionPass{At: ranAt, Deleted: 3}},
		{name: "plain table, held back", ts: domain.TimescaleInfo{}, st: plain, notBefore: now.Add(time.Hour)},
		{name: "plain table, empty", ts: domain.TimescaleInfo{}, st: domain.TableStorageStats{Exists: true}},
		{name: "table missing", ts: tsCommunity, st: domain.TableStorageStats{}, saved: map[string]int{tb.Name: 50}},
		{name: "timescale before 2.0", ts: old, st: hyper},
	}
}

// A table's row on the retention page: what mode it runs in, whether retention is active, the
// reason when it is not, and the numbers read from its storage.
func TestTableViewRows(t *testing.T) {
	want := map[string]string{
		"policy, healthy, compressed":          "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":30,\"mode\":\"policy\",\"active\":true,\"inactive_reason\":\"\",\"last_run_at\":\"2026-10-17T12:00:00Z\",\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=26.5",
		"policy, saved retention":              "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":60,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":30,\"mode\":\"policy\",\"active\":false,\"inactive_reason\":\"The live policy (30 days) differs from the saved retention; it is re-applied within the hour.\",\"last_run_at\":\"2026-10-17T12:00:00Z\",\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"policy, saved retention drifted":      "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":45,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":30,\"mode\":\"policy\",\"active\":false,\"inactive_reason\":\"The live policy (30 days) differs from the saved retention; it is re-applied within the hour.\",\"last_run_at\":\"2026-10-17T12:00:00Z\",\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"policy, saved retention out of range": "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":30,\"mode\":\"policy\",\"active\":false,\"inactive_reason\":\"The saved retention (100000 days) is outside 7–3650 days, so it is not applied and this table is skipped. Save a valid retention.\",\"last_run_at\":\"2026-10-17T12:00:00Z\",\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"policy, no chunks, no compression":    "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":30,\"mode\":\"policy\",\"active\":true,\"inactive_reason\":\"\",\"last_run_at\":\"2026-10-17T12:00:00Z\",\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":null,\"chunk_count\":0,\"oldest_at\":null,\"oldest_kind\":\"\",\"ingest_bytes_per_day\":null} remaining=30",
		"drop chunks, never ran, held back":    "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"drop_chunks\",\"active\":false,\"inactive_reason\":\"Retention starts at 2026-10-17 12:30 UTC: the first control-plane run waits an hour after the upgrade, so the retention can be raised before anything is deleted.\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"drop chunks, ran":                     "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":20,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":null,\"mode\":\"drop_chunks\",\"active\":true,\"inactive_reason\":\"\",\"last_run_at\":\"2026-10-17T00:00:00Z\",\"last_run_deleted\":12,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=16.5",
		"drop chunks, last run failed":         "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"drop_chunks\",\"active\":false,\"inactive_reason\":\"The last control-plane retention run failed; check the control-plane log.\",\"last_run_at\":\"2026-10-17T00:00:00Z\",\"last_run_deleted\":0,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"drop chunks, saved out of range":      "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":null,\"mode\":\"drop_chunks\",\"active\":false,\"inactive_reason\":\"The saved retention (1 days) is outside 7–3650 days, so it is not applied and this table is skipped. Save a valid retention.\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
		"plain table, ran":                     "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"delete\",\"active\":true,\"inactive_reason\":\"\",\"last_run_at\":\"2026-10-17T00:00:00Z\",\"last_run_deleted\":3,\"hypertable\":false,\"total_bytes\":77,\"compression\":null,\"chunk_count\":null,\"oldest_at\":\"2026-10-08T00:00:00Z\",\"oldest_kind\":\"row\",\"ingest_bytes_per_day\":null} remaining=30",
		"plain table, held back":               "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"delete\",\"active\":false,\"inactive_reason\":\"Retention starts at 2026-10-17 13:00 UTC: the first control-plane run waits an hour after the upgrade, so the retention can be raised before anything is deleted.\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":false,\"total_bytes\":77,\"compression\":null,\"chunk_count\":null,\"oldest_at\":\"2026-10-08T00:00:00Z\",\"oldest_kind\":\"row\",\"ingest_bytes_per_day\":null} remaining=+Inf",
		"plain table, empty":                   "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"delete\",\"active\":true,\"inactive_reason\":\"\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":false,\"total_bytes\":0,\"compression\":null,\"chunk_count\":null,\"oldest_at\":null,\"oldest_kind\":\"\",\"ingest_bytes_per_day\":null} remaining=30",
		"table missing":                        "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":50,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":true,\"live_days\":null,\"mode\":\"none\",\"active\":false,\"inactive_reason\":\"The table does not exist (database migrations not applied).\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":false,\"total_bytes\":null,\"compression\":null,\"chunk_count\":null,\"oldest_at\":null,\"oldest_kind\":\"\",\"ingest_bytes_per_day\":null} remaining=+Inf",
		"timescale before 2.0":                 "{\"table\":\"waf_decisions\",\"label\":\"WAF decisions\",\"time_column\":\"recorded_at\",\"retention_days\":30,\"default_days\":30,\"min_days\":7,\"max_days\":3650,\"saved\":false,\"live_days\":null,\"mode\":\"none\",\"active\":false,\"inactive_reason\":\"TimescaleDB older than 2.0 is not supported; retention is not active.\",\"last_run_at\":null,\"last_run_deleted\":null,\"hypertable\":true,\"total_bytes\":5000,\"compression\":{\"enabled\":true,\"compress_after_days\":1.5,\"compressed_chunks\":2,\"total_chunks\":3,\"before_bytes\":600,\"after_bytes\":100,\"ratio\":6},\"chunk_count\":3,\"oldest_at\":\"2026-10-14T00:00:00Z\",\"oldest_kind\":\"chunk\",\"ingest_bytes_per_day\":100} remaining=+Inf",
	}
	now := time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)
	tb := domain.RetentionTables[0]
	for _, c := range tableViewCases(now, tb) {
		s := &Storage{passes: map[string]retentionPass{}, notBefore: c.notBefore}
		if c.pass != nil {
			s.passes[tb.Name] = *c.pass
		}
		v := s.tableView(tb, c.ts, c.st, c.saved, now)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%s remaining=%v", b, v.remainingDays); got != want[c.name] {
			t.Errorf("%s:\n got  %s\n want %s", c.name, got, want[c.name])
		}
	}
}
