package tracefilter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func exePathRule(action string, op string, value any) DetectionRule {
	r := DetectionRule{ID: "r-path", Name: "path", Enabled: true, Action: action,
		Conditions: []RuleCondition{{Field: "exe_path", Op: op, Value: value}}}
	if action == RuleActionDowngrade || action == RuleActionEscalate {
		sev := 1
		if action == RuleActionEscalate {
			sev = 4
		}
		r.SeverityOverride = &sev
	}
	return r
}

// Every text operator, with a value it holds for and one it does not.
var exePathOps = []struct {
	op         string
	holds, not any
}{
	{"eq", "/usr/sbin/sshd", "/tmp/sshd"},
	{"neq", "/tmp/sshd", "/usr/sbin/sshd"},
	{"in", []any{"/usr/sbin/sshd"}, []any{"/tmp/sshd"}},
	{"not_in", []any{"/tmp/sshd"}, []any{"/usr/sbin/sshd"}},
	{"contains", "sbin", "tmp"},
	{"starts_with", "/usr/", "/tmp/"},
	{"starts_with_any", []any{"/opt/", "/usr/"}, []any{"/opt/"}},
	{"glob", "/usr/sbin/*", "/tmp/*"},
}

func TestExePathMatchesOnlyAPathConfirmedOnTheHost(t *testing.T) {
	for _, c := range exePathOps {
		for _, v := range []struct {
			value any
			want  bool
		}{{c.holds, true}, {c.not, false}} {
			rule := exePathRule(RuleActionSuppress, c.op, v.value)
			if err := rule.Validate(); err != nil {
				t.Fatalf("%s: %v", c.op, err)
			}
			for _, e := range []struct {
				what string
				ev   TraceEventPayload
				want bool
			}{
				{"confirmed", TraceEventPayload{ExePath: "/usr/sbin/sshd", ExeOnHost: true}, v.want},
				{"not confirmed", TraceEventPayload{ExePath: "/usr/sbin/sshd"}, false},
				{"no path", TraceEventPayload{}, false},
				{"confirmed without a path", TraceEventPayload{ExeOnHost: true}, false},
			} {
				got, _ := NewTraceRuleEvaluator([]DetectionRule{rule}).Apply(&e.ev)
				if got != e.want {
					t.Errorf("%s %v, %s: matched %v, want %v", c.op, v.value, e.what, got, e.want)
				}
				if matchesCondition(&e.ev, rule.Conditions[0]) != e.want {
					t.Errorf("%s %v, %s: matchesCondition disagrees", c.op, v.value, e.what)
				}
			}
		}
	}
}

func TestExePathTakesTextOperatorsOnly(t *testing.T) {
	for _, op := range []string{"gte", "lte", "bit_and", "bit_none"} {
		if err := exePathRule(RuleActionSuppress, op, float64(1)).Validate(); err == nil {
			t.Errorf("%s on exe_path accepted", op)
		}
	}
}

func TestExePathFromTheAgentIsKeptToStorableText(t *testing.T) {
	long := "/opt/" + strings.Repeat("a", maxExePathBytes)
	for _, c := range []struct{ in, want string }{
		{"/usr/bin/x", "/usr/bin/x"},
		{"/opt/dir with space/é/x (deleted)", "/opt/dir with space/é/x (deleted)"},
		{"/tmp/a\nb\x00c\x1b[31m", "/tmp/a\uFFFDb\uFFFDc\uFFFD[31m"},
		{"/tmp/\u202Egpj.exe\u2028x", "/tmp/\uFFFDgpj.exe\uFFFDx"},
		{"/tmp/\xff\xfe", "/tmp/\uFFFD"},
		{long, long[:maxExePathBytes]},
		{"", ""},
	} {
		ev := TraceEventPayload{EventName: "connect", ExePath: c.in, ExeOnHost: true}
		NormalizeTracePaths(&ev)
		if ev.ExePath != c.want {
			t.Errorf("%q: kept as %q, want %q", c.in, ev.ExePath, c.want)
		}
		// A path that had to be changed is not the file's name any more.
		if ev.ExeOnHost != (ev.ExePath == c.in) {
			t.Errorf("%q: on host %v", c.in, ev.ExeOnHost)
		}
	}
}

// An agent without the field sends no path. A filter with a rule on it decides about its events as the
// filter without that rule does, which is why the field needed no new TraceForwardRevision.
func TestForwardFilterExePathRulesLeaveEventsWithoutAPathAlone(t *testing.T) {
	var path []DetectionRule
	for _, action := range []string{RuleActionSuppress, RuleActionDowngrade, RuleActionEscalate, RuleActionTag} {
		for _, c := range exePathOps {
			for _, value := range []any{c.holds, c.not} {
				path = append(path, exePathRule(action, c.op, value))
			}
		}
	}
	without, _ := mustForwardFilter(t, forwardTestRules(), forwardTestChains())
	with, _ := mustForwardFilter(t, append(path, forwardTestRules()...), forwardTestChains())
	for _, ev := range traceForwardGoldenCorpus() {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		a, ar := without.Decide(raw)
		b, br := with.Decide(raw)
		av, as, _ := without.CorrelationView(raw, time.Unix(0, 0))
		bv, bs, _ := with.CorrelationView(raw, time.Unix(0, 0))
		if a != b || ar != br || as != bs || av.Severity != bv.Severity {
			t.Fatalf("%s: %v %q without, %v %q with a rule on exe_path", raw, a, ar, b, br)
		}
	}
	// The same rules do decide about an event that has a confirmed path.
	raw, err := json.Marshal(TraceEventPayload{EventName: "openat", Category: "file", Comm: "sshd", Filename: "/etc/hosts", ExePath: "/usr/sbin/sshd", ExeOnHost: true})
	if err != nil {
		t.Fatal(err)
	}
	if v, rule := with.Decide(raw); v != TraceForwardSuppressed || rule != "r-path" {
		t.Fatalf("confirmed path: %v %q, want suppressed by r-path", v, rule)
	}
}

// In a built-in rule a list that holds "" matches an event without a path and the listed path,
// confirmed or not. A stored rule keeps the plain list, and so does an agent's filter, which
// does not know which rules are built in: it sends the other events on.
func TestExePathListWithEmptyReadsThePathAsSentInBuiltInRules(t *testing.T) {
	const perl = "/usr/bin/perl"
	stored := exePathRule(RuleActionDowngrade, "in", []any{"", perl})
	if err := stored.Validate(); err != nil {
		t.Fatal(err)
	}
	builtin := stored
	builtin.BuiltIn = true
	for _, c := range []struct {
		what                  string
		ev                    TraceEventPayload
		builtinWant, userWant int
	}{
		{"no path", TraceEventPayload{}, 1, 3},
		{"the listed path, confirmed", TraceEventPayload{ExePath: perl, ExeOnHost: true}, 1, 1},
		{"the listed path, not confirmed", TraceEventPayload{ExePath: perl}, 1, 3},
		{"another path, confirmed", TraceEventPayload{ExePath: "/tmp/x", ExeOnHost: true}, 3, 3},
		{"another path, not confirmed", TraceEventPayload{ExePath: "/tmp/x"}, 3, 3},
	} {
		for _, r := range []struct {
			rule DetectionRule
			want int
		}{{builtin, c.builtinWant}, {stored, c.userWant}} {
			ev := c.ev
			ev.Severity = 3
			NewTraceRuleEvaluator([]DetectionRule{r.rule}).Apply(&ev)
			if ev.Severity != r.want {
				t.Errorf("%s, built-in %v: severity %d, want %d", c.what, r.rule.BuiltIn, ev.Severity, r.want)
			}
		}
	}
	filter, _ := mustForwardFilter(t, []DetectionRule{builtin}, nil)
	for _, exe := range []string{"", perl} {
		raw, err := json.Marshal(TraceEventPayload{EventName: "openat", Category: "file", Comm: "pg_isready", Filename: "/etc/shadow", Severity: 3, ExePath: exe})
		if err != nil {
			t.Fatal(err)
		}
		if v, rule := filter.Decide(raw); v != TraceForwardSend {
			t.Errorf("agent filter, path %q: %v %q, want send", exe, v, rule)
		}
	}
}
