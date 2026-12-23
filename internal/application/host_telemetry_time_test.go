package application

import (
	"testing"
	"time"
)

func TestHostRowTimes(t *testing.T) {
	now := time.Now()
	stamp := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339Nano) }
	for _, tc := range []struct {
		stamp    string
		received bool // the row takes the receive time
	}{
		{stamp(-90 * 24 * time.Hour), false}, // the store decides what retention keeps
		{stamp(23 * time.Hour), false},
		{stamp(25 * time.Hour), true},
		{"9999-01-01T00:00:00Z", true},
		{"0001-01-01T00:00:00Z", true},
		{"yesterday", true},
		{"", true},
	} {
		entries, _ := enforcementRows([]enforcementPayload{{Timestamp: tc.stamp}})
		batch := classifyTraceBatch(&HostTelemetryPayload{TraceEvents: []TraceEventPayload{
			{Timestamp: tc.stamp, Category: "process", Severity: 3},
		}}, "agent", "project", NewTraceRuleEvaluator(nil))
		for _, got := range []time.Time{entries[0].EventTime, batch.rows[0].EventTime} {
			want, _ := time.Parse(time.RFC3339Nano, tc.stamp)
			if tc.received && got.Sub(now).Abs() > time.Minute || !tc.received && !got.Equal(want) {
				t.Errorf("%q stored at %s", tc.stamp, got)
			}
		}
	}

	// An outcome update keeps the agent's time, which finds the stored row.
	ahead := stamp(48 * time.Hour)
	batch := classifyTraceBatch(&HostTelemetryPayload{TraceEvents: []TraceEventPayload{
		{Timestamp: ahead, Category: "process", Severity: 3, OutcomeUpdate: true},
	}}, "agent", "project", NewTraceRuleEvaluator(nil))
	if got := batch.rows[0].EventTime.UTC().Format(time.RFC3339Nano); got != ahead {
		t.Errorf("update time %s, want %s", got, ahead)
	}
}
