package application

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/domain"
)

func TestIncidentSampleNamesACompletedChain(t *testing.T) {
	event := func(severity int, description string) *TraceEventPayload {
		return &TraceEventPayload{EventName: "execve", Comm: "sh", Severity: severity, Description: description, ExePath: "/srv/sh"}
	}
	chain := "execve sh" + domain.CorrelationMark + "First_Chain]"
	for _, tc := range []struct {
		name string
		in   []*TraceEventPayload
		want string
	}{
		{"same severity", []*TraceEventPayload{event(4, "plain"), event(4, chain), event(4, "execve sh"+domain.CorrelationMark+"Second_Chain]"), event(4, "later")}, chain},
		{"lower severity", []*TraceEventPayload{event(4, "plain"), event(3, chain)}, "plain"},
		{"a higher one wins", []*TraceEventPayload{event(3, chain), event(4, "plain")}, "plain"},
	} {
		b := traceBatch{incidents: map[string]*incidentCandidate{}}
		for _, ev := range tc.in {
			b.addIncident(ev)
		}
		if len(b.incidents) != 1 {
			t.Fatalf("%s: %d incidents", tc.name, len(b.incidents))
		}
		for _, got := range b.incidents {
			if got.sample != tc.want {
				t.Errorf("%s: sample %q, want %q", tc.name, got.sample, tc.want)
			}
		}
	}
}

// Each program path is an incident of its own, and so are the events without one.
func TestIncidentsOfABatchByProgramPath(t *testing.T) {
	store := newSectionStore()
	svc, _, incidents := newSectionIngest(store)
	svc.upsertIncidents(context.Background(), "p1", "a1", func() map[string]*incidentCandidate {
		b := traceBatch{incidents: map[string]*incidentCandidate{}}
		for _, path := range []string{"/tmp/a", "/opt/a", "/tmp/a (deleted)", ""} {
			b.addIncident(&TraceEventPayload{EventName: "execve", Comm: "a", Severity: 4, ExePath: path})
		}
		return b.incidents
	}())
	var got []string
	for _, u := range incidents.upserts {
		got = append(got, strings.TrimSuffix(u.ExePath, " (deleted)"))
	}
	slices.Sort(got)
	if want := []string{"", "/opt/a", "/tmp/a"}; !slices.Equal(got, want) {
		t.Fatalf("upserts for paths %q, want %q", got, want)
	}
}

// A file name that looks like the chain mark stays a file name: the event names no chain.
func TestAProgramCannotNameAChain(t *testing.T) {
	store := newSectionStore()
	svc, _, incidents := newSectionIngest(store)
	batch := `{"batch_id":"c1","trace_events":[{"timestamp":"2026-01-02T03:04:05Z","pid":10,"event_name":"unlink",
		"category":"file","severity":3,"severity_name":"high","comm":"agent",
		"description":"Deleted: /tmp/a [correlation:Named_By_A_File]"}]}`
	if err := svc.IngestJSON(context.Background(), "p1", "a1", "", []byte(batch)); err != nil {
		t.Fatal(err)
	}
	const want = "Deleted: /tmp/a [correlation Named_By_A_File]"
	if len(store.traceRows) != 1 || store.traceRows[0].Description != want {
		t.Fatalf("stored rows %+v", store.traceRows)
	}
	if len(incidents.upserts) != 1 || incidents.upserts[0].SampleDesc != want {
		t.Fatalf("incidents %+v", incidents.upserts)
	}
}

// The agent's exe_path and exe_on_host reach the stored event and the incident.
func TestIngestKeepsTheProgramPath(t *testing.T) {
	store := newSectionStore()
	svc, _, incidents := newSectionIngest(store)
	batch := `{"batch_id":"p1","trace_events":[{"timestamp":"2026-01-02T03:04:05Z","pid":10,"event_name":"execve",
		"category":"process","severity":3,"severity_name":"high","comm":"agent","description":"ran agent",
		"exe_path":"/opt/vendor/agent","exe_on_host":true}]}`
	if err := svc.IngestJSON(context.Background(), "p1", "a1", "", []byte(batch)); err != nil {
		t.Fatal(err)
	}
	if len(store.traceRows) != 1 || store.traceRows[0].ExePath != "/opt/vendor/agent" || !store.traceRows[0].ExeOnHost {
		t.Fatalf("stored rows %+v", store.traceRows)
	}
	if len(incidents.upserts) != 1 || incidents.upserts[0].ExePath != "/opt/vendor/agent" || !incidents.upserts[0].ExeOnHost {
		t.Fatalf("incidents %+v", incidents.upserts)
	}
}
