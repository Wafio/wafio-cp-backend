package agentserver

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// The fields an exemption can name come from the sender of a request: they are bounded at ingest, other
// forms and unknown engines are dropped, and neither list stays without the other.
func TestTuningFieldsAtIngest(t *testing.T) {
	script := `form:<script>alert(1)</script>`
	ingest := func(components, engines []string) ([]string, []string) {
		dec := &agentv1.WAFDecisionEvent{TuningComponents: components, TuningEngines: engines}
		redactDecisionAtIngest(dec)
		row := decisionRowFromEvent("p", "a", "", dec)
		return row.TuningComponents, row.TuningEngines
	}
	components, engines := ingest(
		[]string{"header:Host", "json:content", "form:" + strings.Repeat("a", 300), "form:a\x00", script, script, "json:/content"},
		[]string{"*", "nope", strings.Repeat("x", 40), "xss", "xss", "cmd"})
	if !slices.Equal(components, []string{script, "json:/content"}) || !slices.Equal(engines, []string{"xss", "cmd"}) {
		t.Errorf("kept %q %q", components, engines)
	}

	var many []string
	for i := range 40 {
		many = append(many, "form:f"+strconv.Itoa(i))
	}
	if components, engines = ingest(many, []string{"sql"}); len(components) != 8 || len(engines) != 1 {
		t.Errorf("40 fields: %d kept, engines %q", len(components), engines)
	}
	for name, in := range map[string][2][]string{
		"no engine":    {{"json:/content"}, {"nope"}},
		"no component": {{"query:q"}, {"sql"}},
		"old agent":    {nil, nil},
	} {
		if components, engines = ingest(in[0], in[1]); components != nil || engines != nil {
			t.Errorf("%s: %q %q", name, components, engines)
		}
	}
}
