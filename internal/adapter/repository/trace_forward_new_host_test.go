package repository

import (
	"bytes"
	"cmp"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

const newHostForwardFilterPath = "testdata/new_host_trace_forward_filter.json"

// The filter message a host gets as soon as it connects: the built-in rules in
// ListRules order (priority, then insertion) and the built-in chains. Rule ids
// are fixed, in the form of the database's uuids, so the file does not change
// between runs. The host agent's bench lab embeds a copy as the filter of its
// fake control plane. To record it again:
// WAFIO_UPDATE_NEW_HOST_FILTER=1 go test -run TestNewHostForwardFilterRecorded ./internal/adapter/repository
func TestNewHostForwardFilterRecorded(t *testing.T) {
	rules := builtinRules("p", "h")
	slices.SortStableFunc(rules, func(a, b domain.DetectionRule) int { return cmp.Compare(a.Priority, b.Priority) })
	for i := range rules {
		rules[i].ID = fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
	}
	msg, _ := application.BuildTraceForwardFilter(rules, application.BuiltinCorrelationRules())
	if _, _, err := application.ParseTraceForwardFilter(msg); err != nil {
		t.Fatalf("the new-host filter does not parse: %v", err)
	}
	if os.Getenv("WAFIO_UPDATE_NEW_HOST_FILTER") == "1" {
		if err := os.WriteFile(newHostForwardFilterPath, msg, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(newHostForwardFilterPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, want) {
		t.Fatalf("the built-in rules or chains changed; record the filter again with WAFIO_UPDATE_NEW_HOST_FILTER=1 and copy %s to tools/benchlab/fakecp/testdata in wafio-agent-host", newHostForwardFilterPath)
	}
}
