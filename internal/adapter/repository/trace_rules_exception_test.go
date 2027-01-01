package repository

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

// The exceptions the dashboard prefills, run with the whole built-in library. The dashboard checks against
// the same file that these are the rules it builds.
type dashboardRules struct {
	ByName       domain.DetectionRule `json:"by_name"`
	ByNameSetuid domain.DetectionRule `json:"by_name_setuid"`
	Explore      domain.DetectionRule `json:"explore"`
	ByPath       []struct {
		Comm string               `json:"comm"`
		Path string               `json:"path"`
		Rule domain.DetectionRule `json:"rule"`
	} `json:"by_path"`
	ProgramNames []string `json:"program_names"`
}

func readDashboardRules(t *testing.T) dashboardRules {
	t.Helper()
	raw, err := os.ReadFile("../../../test/frontend-fixtures/known-program.json")
	if err != nil {
		t.Fatal(err)
	}
	var rules dashboardRules
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	return rules
}

// saved is the rule as the API stores it; it fails the test when the API would refuse it.
func saved(t *testing.T, rule domain.DetectionRule, name string) *domain.DetectionRule {
	t.Helper()
	rule.ID, rule.Name, rule.Enabled = "operator", name, true
	if err := rule.Validate(); err != nil {
		t.Fatalf("%s: the API would refuse it: %v", name, err)
	}
	return &rule
}

// withCondition returns rule with the value of one of its eq conditions replaced.
func withCondition(t *testing.T, rule *domain.DetectionRule, field string, value any) *domain.DetectionRule {
	t.Helper()
	out := *rule
	out.Conditions = slices.Clone(rule.Conditions)
	i := slices.IndexFunc(out.Conditions, func(c domain.RuleCondition) bool { return c.Field == field })
	if i < 0 {
		t.Fatalf("no condition on %s", field)
	}
	out.Conditions[i].Value = value
	return &out
}

// classifyOnHost is ingest for a host with the built-in rules and, unless nil, one saved exception. It
// returns the stored severity, or -1 when the event is dropped.
func classifyOnHost(ev application.TraceEventPayload, exception *domain.DetectionRule) int {
	rules := builtinRules("p", "h")
	if exception != nil {
		rules = append(rules, *exception)
	}
	slices.SortStableFunc(rules, func(a, b domain.DetectionRule) int { return a.Priority - b.Priority })
	suppressed, _, pre := application.ClassifyTraceEvent(&ev, application.NewTraceRuleEvaluator(rules))
	if suppressed || !application.StoreTraceEvent(&ev, pre) {
		return -1
	}
	return ev.Severity
}

var passwordFiles = []string{"/etc/shadow", "/etc/gshadow", "/etc/master.passwd"}

func exceptionRead(comm, file string, flags int64) application.TraceEventPayload {
	ev := openEv(comm, "systemd", file, 3, 0, false)
	ev.Flags = flags
	return ev
}

func TestKnownProgramByNameKeepsPasswordFilesAndWrites(t *testing.T) {
	// A read the classifier keeps high for every program, and not a password file.
	const harmless = "/etc/ssh/ssh_host_ed25519_key"
	base := saved(t, readDashboardRules(t).ByName, "by_name")
	// useradd is one the built-in shadow rule leaves out; nginx and python3 have rules of their own.
	for _, comm := range []string{"useradd", "backupd", "nginx", "python3"} {
		rule := withCondition(t, base, "comm", comm)
		for _, file := range passwordFiles {
			for _, flags := range []int64{0, 1} {
				ev := exceptionRead(comm, file, flags)
				if got := classifyOnHost(ev, rule); got < 3 {
					t.Errorf("%s opens %s with flags %d: severity %d, want high or critical", comm, file, flags, got)
				}
			}
		}
		if got := classifyOnHost(exceptionRead(comm, harmless, 0), rule); got != 1 {
			t.Errorf("%s reads %s: severity %d, want 1", comm, harmless, got)
		}
		for _, flags := range []int64{1, 2, 64, 512} {
			if got := classifyOnHost(exceptionRead(comm, harmless, flags), rule); got < 3 {
				t.Errorf("%s opens %s with flags %d: severity %d, a write must not be lowered", comm, harmless, flags, got)
			}
		}
		// The name is all the rule has: the same name from another path is lowered too.
		elsewhere := exceptionRead(comm, harmless, 0)
		elsewhere.ExePath, elsewhere.ExeOnHost = "/tmp/"+comm, true
		if got := classifyOnHost(elsewhere, rule); got != 1 {
			t.Errorf("%s from another path: severity %d, want 1", comm, got)
		}
		if got := classifyOnHost(exceptionRead(comm, harmless, 0), nil); got < 3 {
			t.Errorf("%s on a host without the rule: severity %d, want high", comm, got)
		}
	}
}

func TestKnownProgramByNameKeepsRaisedCredentialChanges(t *testing.T) {
	rule := saved(t, readDashboardRules(t).ByNameSetuid, "by_name_setuid")
	if got := classifyOnHost(credEv("setuid", "sh", "sshd", 0, 4, 1000, false), rule); got != 4 {
		t.Errorf("sh asks for root: severity %d, want 4", got)
	}
	if got := classifyOnHost(credEv("setuid", "sh", "sshd", 33, 3, 0, false), rule); got != 1 {
		t.Errorf("sh switches to another user: severity %d, want 1", got)
	}
}

// Built-in rules 33, 34, 40 and 81 raise what an exception made from one event of the same kind would drop.
func TestEventExceptionLeavesRaisedEvents(t *testing.T) {
	base := saved(t, readDashboardRules(t).Explore, "explore")
	quiet := func(comm string) application.TraceEventPayload {
		return exceptionRead(comm, "/etc/ssh/ssh_host_ed25519_key", 0)
	}
	for _, c := range []struct {
		rule           string
		comm, event    string
		raised, inside application.TraceEventPayload
	}{
		{"web server credential access", "nginx", "openat", exceptionRead("nginx", "/etc/shadow", 0), quiet("nginx")},
		{"interpreter shadow read", "python3", "openat", exceptionRead("python3", "/etc/shadow", 0), quiet("python3")},
		{"shell root uid request", "sh", "setuid", credEv("setuid", "sh", "sshd", 0, 3, 1000, false), credEv("setuid", "sh", "sshd", 33, 3, 0, false)},
		{"shadow read by unknown process", "backupd", "openat", exceptionRead("backupd", "/etc/shadow", 0), quiet("backupd")},
	} {
		rule := withCondition(t, withCondition(t, base, "comm", c.comm), "event_name", c.event)
		if got := classifyOnHost(c.raised, rule); got != 4 {
			t.Errorf("%s: severity %d, want 4", c.rule, got)
		}
		if got := classifyOnHost(c.inside, rule); got != -1 {
			t.Errorf("%s: the excepted event is stored at %d, want dropped", c.rule, got)
		}
		if got := classifyOnHost(c.inside, nil); got < 3 {
			t.Errorf("%s: without the exception severity %d, want high", c.rule, got)
		}
	}
}

func TestKnownProgramByPath(t *testing.T) {
	const harmless = "/etc/ssh/ssh_host_ed25519_key"
	cases := readDashboardRules(t).ByPath
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range cases {
		rule := saved(t, c.Rule, c.Path)
		at := func(ev application.TraceEventPayload, path string, onHost bool) int {
			ev.ExePath, ev.ExeOnHost = path, onHost
			return classifyOnHost(ev, rule)
		}
		if slices.ContainsFunc(c.Rule.Conditions, func(rc domain.RuleCondition) bool { return rc.Field == "flags" }) {
			// Ahead of the built-in rules or behind them, the exception leaves every password file as it was.
			for _, file := range passwordFiles {
				if got := at(exceptionRead(c.Comm, file, 0), c.Path, true); got < 3 {
					t.Errorf("%s at priority %d reads %s: severity %d, want high or critical", c.Path, c.Rule.Priority, file, got)
				}
			}
			if got := at(exceptionRead(c.Comm, harmless, 0), c.Path, true); got != 1 {
				t.Errorf("%s reads %s: severity %d, want 1", c.Path, harmless, got)
			}
			// A user can start the program with a library of their own (LD_PRELOAD), so ahead of the built-in rules
			// the exception holds for root alone.
			byUser := exceptionRead(c.Comm, harmless, 0)
			byUser.UID = 1000
			if got := at(byUser, c.Path, true); c.Rule.Priority == 1 && got < 3 {
				t.Errorf("%s run by another user reads %s: severity %d, want high", c.Path, harmless, got)
			}
			for _, file := range []string{"/etc/shadow", harmless} {
				for _, flags := range []int64{1, 2, 64, 512} {
					if got := at(exceptionRead(c.Comm, file, flags), c.Path, true); got < 3 {
						t.Errorf("%s opens %s with flags %d: severity %d, a write must not be lowered", c.Path, file, flags, got)
					}
				}
			}
			for what, got := range map[string]int{
				"a path not confirmed":      at(exceptionRead(c.Comm, harmless, 0), c.Path, false),
				"the name elsewhere":        at(exceptionRead(c.Comm, harmless, 0), "/tmp/"+c.Comm, true),
				"no path":                   at(exceptionRead(c.Comm, harmless, 0), "", false),
				"another name at that path": at(exceptionRead("other", harmless, 0), c.Path, true),
			} {
				if got < 3 {
					t.Errorf("%s, %s: severity %d, want high", c.Path, what, got)
				}
			}
			continue
		}
		if got := at(credEv("setuid", c.Comm, "sshd", 0, 4, 1000, false), c.Path, true); got != 4 {
			t.Errorf("%s asks for root: severity %d, want 4", c.Path, got)
		}
		if got := at(credEv("setuid", c.Comm, "sshd", 33, 3, 0, false), c.Path, true); got != 1 {
			t.Errorf("%s switches to another user: severity %d, want 1", c.Path, got)
		}
	}
}

// Behind the built-in rules the exception still needs its condition on the file: those rules do not raise every
// read of a password file, so without it the exception lowers some.
func TestKnownProgramBehindTheBuiltinRulesNeedsTheFileCondition(t *testing.T) {
	base := saved(t, readDashboardRules(t).ByName, "by_name")
	open := *base
	open.Conditions = slices.DeleteFunc(slices.Clone(base.Conditions), func(c domain.RuleCondition) bool { return c.Field == "filename" })
	for _, c := range []struct {
		comm, file string
		want       int
	}{
		{"agent", "/etc/gshadow", 1},
		{"agent", "/etc/master.passwd", 1},
		{"useradd", "/etc/shadow", 1},
		// A built-in rule raises this one and decides first.
		{"agent", "/etc/shadow", 4},
	} {
		if got := classifyOnHost(exceptionRead(c.comm, c.file, 0), withCondition(t, &open, "comm", c.comm)); got != c.want {
			t.Errorf("%s reads %s without the file condition: severity %d, want %d", c.comm, c.file, got, c.want)
		}
		if got := classifyOnHost(exceptionRead(c.comm, c.file, 0), withCondition(t, base, "comm", c.comm)); got < 3 {
			t.Errorf("%s reads %s with it: severity %d, want high or critical", c.comm, c.file, got)
		}
	}
}

// The dashboard never lets an exception for these names run before the built-in rules: the list it keeps has to
// cover the ones the rules at 33, 34 and 40 name.
func TestKnownProgramSharedNamesFollowTheBuiltinRules(t *testing.T) {
	var names []string
	for _, rule := range builtinRules("p", "h") {
		if rule.Priority != 33 && rule.Priority != 34 && rule.Priority != 40 {
			continue
		}
		for _, c := range rule.Conditions {
			if c.Field != "comm" {
				continue
			}
			list, ok := c.Value.([]string)
			if c.Op != "in" || !ok {
				t.Fatalf("%s: comm is not a list, so the dashboard's names cannot be compared with it", rule.Name)
			}
			names = append(names, list...)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if want := readDashboardRules(t).ProgramNames; !slices.Equal(names, want) {
		t.Errorf("program_names in the fixture: %q, the built-in rules name %q", want, names)
	}
}
