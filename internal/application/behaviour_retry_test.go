package application

// A batch that is sent again, a store that cannot take one, and how long ingest trusts what it knows.

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// heldProgress keeps the progress of a batch between its deliveries, as the repository does.
type heldProgress struct {
	fakeTelemetryStore
	batches map[string]*domain.TelemetryProgress
}

func (h *heldProgress) BeginTelemetryBatch(_ context.Context, _, _, batch string, _ []byte) (*domain.TelemetryProgress, func(), error) {
	if p := h.batches[batch]; p != nil && batch != "" {
		return p, func() {}, nil
	}
	p := domain.NewTelemetryProgress()
	h.batches[batch] = &p
	return &p, func() {}, nil
}

// askedBehaviour is a store that counts what it is asked and what the decisions would add to incidents.
type askedBehaviour struct {
	err       error
	accepted  bool   // every entry asked for is accepted
	except    string // but for this target
	recording bool   // the project only records
	calls     int
	counted   int64
	listed    []string // the targets the lists were given or held
	reported  []string // the targets of the incidents
	texts     []string
}

func (a *askedBehaviour) Behaviour(_ context.Context, q domain.BehaviourQuery, decide func(*domain.BehaviourState) []*domain.BehaviourReport) error {
	a.calls++
	if a.err != nil {
		return a.err
	}
	st := &domain.BehaviourState{Alerts: !a.recording, Services: map[string]*domain.BehaviourService{},
		Entries: map[tracefilter.ListKey]*domain.BehaviourEntry{}, Accepted: map[tracefilter.ListKey]bool{},
		Groups: map[string]*domain.BehaviourOpenGroup{}}
	for _, key := range q.Keys {
		st.Accepted[key] = a.accepted && key.Target != a.except
	}
	for _, r := range decide(st) {
		a.counted += r.Count
		a.reported, a.texts = append(a.reported, r.Target), append(a.texts, r.Text)
	}
	for key := range st.Entries {
		a.listed = append(a.listed, key.Target)
	}
	return nil
}

func curlByPHP() TraceEventPayload {
	return TraceEventPayload{EventName: "execve", Category: "process", Unit: "php-fpm.service", UID: 33, Comm: "php-fpm",
		ExePath: "/usr/sbin/php-fpm8.3", Filename: "/usr/bin/curl", Severity: 1, PID: 1}
}

// behaviourIngest is ingest with the script host check on, and the rows it admitted.
func behaviourIngest(store domain.BehaviourStore) (*HostTelemetryIngest, *int) {
	high := 3
	s := &HostTelemetryIngest{
		Telemetry: &heldProgress{fakeTelemetryStore: fakeTelemetryStore{projectID: "p", hostID: "host"}, batches: map[string]*domain.TelemetryProgress{}},
		Hosts:     fakeHeartbeats{}, Incidents: &fakeIncidents{}, Behaviour: store,
		Rules: &fakeRules{rules: []domain.DetectionRule{{ID: "check", BuiltIn: true, Enabled: true,
			Action: domain.RuleActionEscalate, SeverityOverride: &high,
			Conditions: []domain.RuleCondition{{Field: tracefilter.BehaviourField, Op: "eq", Value: tracefilter.CheckScriptHost}}}}},
	}
	admitted := new(int)
	s.traceAdmission = func(_ context.Context, _ string, rows []domain.TraceEventRow) error {
		*admitted += len(rows)
		return nil
	}
	return s, admitted
}

func sendBehaviour(s *HostTelemetryIngest, ev TraceEventPayload, batch string) error {
	return s.IngestDecoded(context.Background(), "p", "agent", "", &HostTelemetryPayload{BatchID: batch, TraceEvents: []TraceEventPayload{ev}})
}

// pythonByPHP is the attempt and the return of PHP running a script in a temporary folder.
func pythonByPHP() (attempt, back TraceEventPayload) {
	attempt = curlByPHP()
	attempt.Filename, attempt.Args, attempt.PID, attempt.TID, attempt.ProcessStartNS = "/usr/bin/python3", "/tmp/report.py", 7, 7, "7"
	back = attempt
	back.EventName, back.Comm, back.ParentComm, back.ExePath, back.Args = "exec_exit", "python3", "php-fpm8.3", "/usr/bin/python3.12", ""
	back.EventID = "python"
	return attempt, back
}

// openByHandle is an exec of an open descriptor in a container by the program by, and its return.
func openByHandle(by string, onHost bool, ran string) (attempt, back TraceEventPayload) {
	attempt = TraceEventPayload{EventName: "execve", Category: "process", Unit: "container", ContainerImage: "web:1", Comm: "runc",
		ExePath: by, ExeOnHost: onHost, Filename: "/proc/self/fd/6", Args: "init", PID: 7, TID: 7, ProcessStartNS: "7"}
	back = attempt
	back.EventName, back.EventID, back.Comm, back.ExePath, back.ExeOnHost, back.Args = "exec_exit", "back", "6", ran, false, ""
	back.Filename, back.AskedPath = "", attempt.Filename
	return attempt, back
}

// A container runtime runs itself from memory in each new container and for each command in one. That is
// not the container's, and another program that does it is.
func TestBehaviourStartOfAnOpenFile(t *testing.T) {
	for _, tc := range []struct {
		name, by         string
		onHost           bool
		ran              string
		listed, reported []string
	}{
		{"the runtime, its file not told", "/usr/bin/runc", true, "", nil, nil},
		{"the runtime", "/usr/bin/runc", true, "/memfd:runc (deleted)", nil, nil},
		{"a runtime not known to be the host's, its file not told", "/usr/bin/runc", false, "", []string{"runc from memory"}, nil},
		{"a runtime not known to be the host's", "/usr/bin/crun", false, "/memfd:crun (deleted)", []string{"crun from memory"}, nil},
		{"systemd in the container", "/usr/lib/systemd/systemd", false, "/usr/lib/systemd/systemd-executor", []string{"/usr/lib/systemd/systemd-executor"}, nil},
		{"a file of the container called systemd", "/usr/lib/systemd/systemd", false, "/memfd:x (deleted)", []string{"file in memory"}, []string{"file in memory"}},
		{"another program", "/usr/bin/app", false, "/memfd:x (deleted)", []string{"file in memory"}, []string{"file in memory"}},
		{"a file that is no memory", "/usr/bin/app", false, "/usr/bin/id", []string{"/usr/bin/id"}, nil},
		{"a temporary file", "/usr/bin/app", false, "/tmp/x (deleted)", []string{"temporary file"}, []string{"temporary file"}},
	} {
		for _, apart := range []bool{false, true} {
			store := &askedBehaviour{}
			s, _ := behaviourIngest(store)
			rules := s.Rules.(*fakeRules)
			rules.rules[0].Conditions = []domain.RuleCondition{{Field: tracefilter.BehaviourField, Op: "eq", Value: tracefilter.CheckTemporaryStart}}
			attempt, back := openByHandle(tc.by, tc.onHost, tc.ran)
			batches := [][]TraceEventPayload{{attempt, back}}
			if apart {
				batches = [][]TraceEventPayload{{attempt}, {back}}
			}
			for i, events := range batches {
				if err := s.IngestDecoded(context.Background(), "p", "agent", "", &HostTelemetryPayload{BatchID: strconv.Itoa(i), TraceEvents: events}); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(store.listed)
			store.listed = slices.Compact(store.listed)
			listed, reported := tc.listed, tc.reported
			if by := path.Base(tc.by); apart && !tc.onHost && by == "app" {
				// The attempt is judged before its return is there: it can only be taken for one in memory.
				reported = []string{"file in memory"}
				if !slices.Contains(listed, "file in memory") {
					listed = append([]string{"file in memory"}, listed...)
					slices.Sort(listed)
				}
				if tc.ran != "" && !strings.HasPrefix(tc.ran, "/memfd:") {
					listed = []string{"file in memory"} // the exec is told already
				}
			}
			if !slices.Equal(store.listed, listed) || !slices.Equal(store.reported, reported) {
				t.Errorf("%s, in two batches %v: listed %q and reported %q, want %q and %q", tc.name, apart, store.listed, store.reported, listed, reported)
			}
		}
	}
}

// Of two threads that start a program at once either can run. The return says which, so what the other
// asked for hides nothing. A thread whose exec failed is out of it, one whose exec has no return is not.
func TestBehaviourReturnOfOneOfTwoThreads(t *testing.T) {
	const tool, accepted = "/opt/tool", "/usr/bin/id"
	at := func(event, file string, tid, ret int) TraceEventPayload {
		ev := TraceEventPayload{EventName: event, Category: "process", Unit: "app.service", Comm: "app", ExePath: "/opt/app",
			Filename: file, PID: 7, TID: tid, ProcessStartNS: "7", RetVal: ret, EventID: event + file + strconv.Itoa(tid+ret)}
		if event == "exec_exit" {
			ev.Filename, ev.AskedPath, ev.Comm, ev.ExePath = "", file, path.Base(file), file
		}
		return ev
	}
	many := []TraceEventPayload{at("execve", tool, 7, 0)}
	for tid := 20; tid < 32; tid++ {
		many = append(many, at("execve", accepted, tid, 0))
	}
	for tid := 20; tid < 31; tid++ {
		many = append(many, at("exec_exit", accepted, tid, -linuxENOENT))
	}
	for _, tc := range []struct {
		name   string
		events []TraceEventPayload
		alone  bool // the return is judged by itself
	}{
		{"one thread", []TraceEventPayload{at("execve", accepted, 7, 0)}, false},
		{"one thread again", []TraceEventPayload{at("execve", tool, 7, 0), at("execve", accepted, 7, 0)}, false},
		{"two threads", []TraceEventPayload{at("execve", tool, 7, 0), at("execve", accepted, 8, 0)}, true},
		{"the first failed", []TraceEventPayload{at("execve", tool, 7, 0), at("execve", accepted, 8, 0), at("exec_exit", tool, 7, -linuxENOENT)}, false},
		{"the second failed and tries again", []TraceEventPayload{at("execve", tool, 7, 0), at("execve", accepted, 8, 0),
			at("exec_exit", accepted, 8, -linuxENOENT), at("execve", accepted, 8, 0)}, true},
		{"the second also tries by handle", []TraceEventPayload{at("execve", tool, 7, 0), at("execveat", accepted, 8, 0), at("execve", accepted, 8, 0)}, true},
		{"many", many, true},
	} {
		for _, apart := range []bool{false, true} {
			store := &askedBehaviour{accepted: true, except: tool}
			s, _ := behaviourIngest(store)
			batches := [][]TraceEventPayload{append(slices.Clone(tc.events), at("exec_exit", tool, 7, 0))}
			if apart {
				batches = nil
				for _, ev := range append(slices.Clone(tc.events), at("exec_exit", tool, 7, 0)) {
					batches = append(batches, []TraceEventPayload{ev})
				}
			}
			for i, events := range batches {
				if err := s.IngestDecoded(context.Background(), "p", "agent", "", &HostTelemetryPayload{BatchID: strconv.Itoa(i), TraceEvents: events}); err != nil {
					t.Fatal(err)
				}
			}
			if got := slices.Contains(store.listed, tool); got != tc.alone {
				t.Errorf("%s, in batches of one %v: listed %q", tc.name, apart, store.listed)
			}
		}
	}
}

// An accepted start from memory hides no other file run by its descriptor.
func TestBehaviourAcceptedMemoryHidesNoOtherFile(t *testing.T) {
	store := &askedBehaviour{accepted: true, except: "/usr/bin/id"}
	s, _ := behaviourIngest(store)
	attempt, back := openByHandle("/usr/bin/app", false, "/usr/bin/id")
	for i, ev := range []TraceEventPayload{attempt, back} {
		if err := sendBehaviour(s, ev, strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Contains(store.listed, "/usr/bin/id") {
		t.Errorf("listed %q", store.listed)
	}
}

// A link can have the name of another program, so the incident names the one that ran too.
func TestBehaviourNamesTheProgramThatRan(t *testing.T) {
	for _, tc := range []struct {
		asked, comm, ran, want string
		retval                 int
	}{
		{"/var/www/uploads/nc1", "nc1", "/usr/bin/curl", " started nc. The program that ran is /usr/bin/curl.", 0},
		{"/var/www/uploads/nc1", "php-fpm8.3", "/usr/sbin/php-fpm8.3", " tried to start nc.", -13},
		{"/usr/bin/python3", "python3", "/usr/bin/python3.12", " started python.", 0},
		{"/usr/bin/curl", "curl", "", " started curl.", 0},
	} {
		store := &askedBehaviour{}
		s, _ := behaviourIngest(store)
		attempt := curlByPHP()
		attempt.Filename, attempt.TID, attempt.ProcessStartNS = tc.asked, 1, "7"
		back := attempt
		back.EventName, back.Filename, back.AskedPath, back.Comm, back.ExePath, back.RetVal = "exec_exit", "", tc.asked, tc.comm, tc.ran, tc.retval
		if err := s.IngestDecoded(context.Background(), "p", "agent", "", &HostTelemetryPayload{BatchID: "1", TraceEvents: []TraceEventPayload{attempt, back}}); err != nil {
			t.Fatal(err)
		}
		if len(store.texts) != 1 || !strings.HasSuffix(store.texts[0], tc.want) {
			t.Errorf("%s that is %s: %q, want one that ends in %q", tc.asked, tc.ran, store.texts, tc.want)
		}
	}
}

// The return of an exec teaches nothing of its own when its batch is refused and comes back.
func TestBehaviourReturnSentAgainStaysWithItsAttempt(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		store := &askedBehaviour{accepted: accepted}
		s, _ := behaviourIngest(store)
		attempt, back := pythonByPHP()
		if err := sendBehaviour(s, attempt, "1"); err != nil {
			t.Fatal(err)
		}
		admit, full := s.traceAdmission, true
		s.traceAdmission = func(ctx context.Context, agent string, rows []domain.TraceEventRow) error {
			if full {
				return errors.New("queue full")
			}
			return admit(ctx, agent, rows)
		}
		if sendBehaviour(s, back, "2") == nil {
			t.Fatal("a refused batch is taken")
		}
		full = false
		if err := sendBehaviour(s, back, "2"); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(store.listed, "python") {
			t.Fatalf("accepted %v: listed %v", accepted, store.listed)
		}
	}
}

// Another thread's exec that fails leaves the attempt of this one.
func TestBehaviourFailedExecOfAnotherThread(t *testing.T) {
	store := &askedBehaviour{}
	s, _ := behaviourIngest(store)
	s.Rules.(*fakeRules).rules[0].Conditions[0].Value = tracefilter.CheckServerStart
	real := TraceEventPayload{EventName: "execve", Category: "process", Unit: "nginx.service", UID: 33, Comm: "nginx",
		ExePath: "/usr/sbin/nginx", Filename: "/bin/ls", Severity: 1, PID: 10, TID: 12, ProcessStartNS: "10"}
	none := real
	none.Filename, none.TID = "/nothing", 11
	noneBack := none
	noneBack.EventName, noneBack.RetVal = "exec_exit", -linuxENOENT
	back := real
	back.EventName, back.TID, back.Comm, back.ParentComm, back.ExePath = "exec_exit", 10, "ls", "nginx", "/bin/ls"
	if err := s.IngestDecoded(context.Background(), "p", "agent", "", &HostTelemetryPayload{
		TraceEvents: []TraceEventPayload{none, real, noneBack, back}}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(store.reported, "/bin/ls") {
		t.Fatalf("reported %v", store.reported)
	}
}

// A process has one return for each attempt: one that comes after it is of an exec of its own, although its
// attempt was not sent, also when the first return failed. Agents without event ids tell returns apart by
// their time.
func TestBehaviourSecondReturnOfAProcess(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		for _, c := range []struct {
			ids bool
			ret int // of the first return
		}{{true, 0}, {false, 0}, {true, -13}} {
			store := &askedBehaviour{accepted: accepted, except: "curl"}
			s, _ := behaviourIngest(store)
			attempt, back := pythonByPHP()
			second := back
			back.RetVal = c.ret
			second.Filename, second.Comm, second.ExePath = "/usr/bin/curl", "curl", "/usr/bin/curl"
			back.Timestamp, second.Timestamp = "2026-01-02T03:04:05.000000001Z", "2026-01-02T03:04:06.000000001Z"
			second.EventID = "curl"
			if !c.ids {
				back.EventID, second.EventID = "", ""
			}
			for i, ev := range []TraceEventPayload{attempt, back, second} {
				if err := sendBehaviour(s, ev, strconv.Itoa(i)); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Contains(store.reported, "curl") {
				t.Errorf("accepted %v, %+v: reported %v", accepted, c, store.reported)
			}
		}
	}
}

// Another thread's exec that fails in a later batch neither is the attempt's return nor takes its place.
func TestBehaviourFailedExecOfAnotherThreadLater(t *testing.T) {
	store := &askedBehaviour{}
	s, _ := behaviourIngest(store)
	attempt, back := pythonByPHP()
	failed := curlByPHP()
	failed.EventName, failed.EventID, failed.PID, failed.TID, failed.ProcessStartNS, failed.RetVal = "exec_exit", "curl", 7, 8, "7", -13
	for i, ev := range []TraceEventPayload{attempt, failed, back} {
		if err := sendBehaviour(s, ev, strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if slices.Contains(store.listed, "python") {
		t.Fatalf("listed %v", store.listed)
	}
}

// While the project only records, nothing is stored as high.
func TestBehaviourRecordingRaisesNothing(t *testing.T) {
	s, _ := behaviourIngest(&askedBehaviour{recording: true})
	var severity []int
	s.traceAdmission = func(_ context.Context, _ string, rows []domain.TraceEventRow) error {
		for _, row := range rows {
			severity = append(severity, row.Severity)
		}
		return nil
	}
	if err := sendBehaviour(s, curlByPHP(), "1"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(severity, []int{1}) {
		t.Fatalf("stored with severity %v", severity)
	}
}

func TestBehaviourChecksAreTheBuiltInRules(t *testing.T) {
	rule := domain.DetectionRule{ID: "custom", Enabled: true,
		Conditions: []domain.RuleCondition{{Field: tracefilter.BehaviourField, Op: "eq", Value: tracefilter.CheckScriptHost}}}
	if checks := behaviourChecks([]domain.DetectionRule{rule}); len(checks) != 0 {
		t.Fatalf("a custom rule turns on %v", checks)
	}
}

func TestBehaviourBatchSentAgainCountsOnce(t *testing.T) {
	store := &askedBehaviour{}
	s, _ := behaviourIngest(store)
	full := true
	s.traceAdmission = func(context.Context, string, []domain.TraceEventRow) error {
		if full {
			return errors.New("queue full")
		}
		return nil
	}
	if sendBehaviour(s, curlByPHP(), "1") == nil {
		t.Fatal("a refused batch is taken")
	}
	full = false
	if err := sendBehaviour(s, curlByPHP(), "1"); err != nil {
		t.Fatal(err)
	}
	if store.calls != 2 || store.counted != 1 {
		t.Fatalf("judged %d times, %d counted; want 2 and 1", store.calls, store.counted)
	}
}

// unreadRules is a host whose detection rules cannot be read.
type unreadRules struct{ *fakeRules }

func (unreadRules) ListRules(context.Context, string, string) ([]domain.DetectionRule, error) {
	return nil, errors.New("a row that does not read")
}

func TestBehaviourFailureSendsTheBatchBackOnce(t *testing.T) {
	for _, unread := range []bool{false, true} {
		store := &askedBehaviour{}
		s, admitted := behaviourIngest(store)
		if unread {
			s.Rules = unreadRules{s.Rules.(*fakeRules)}
		} else {
			store.err = errors.New("connection reset")
		}
		var logged bytes.Buffer
		log.SetOutput(&logged)
		t.Cleanup(func() { log.SetOutput(os.Stderr) })
		event := func(pid int) TraceEventPayload {
			ev := curlByPHP()
			ev.PID = pid
			return ev
		}
		if sendBehaviour(s, event(1), "1") == nil || *admitted != 0 {
			t.Fatalf("unread %v: a batch that was not judged is taken, %d rows admitted", unread, *admitted)
		}
		// A failure that stays must not cost the events.
		if err := sendBehaviour(s, event(1), "1"); err != nil || *admitted != 1 {
			t.Fatalf("unread %v: %v, %d rows admitted", unread, err, *admitted)
		}
		// HTTP has no batch id and sends nothing again.
		if err := sendBehaviour(s, event(2), ""); err != nil || *admitted != 2 {
			t.Fatalf("unread %v: %v, %d rows admitted", unread, err, *admitted)
		}
		if n := strings.Count(logged.String(), "behaviour of host"); n != 1 {
			t.Fatalf("unread %v: %d lines logged:\n%s", unread, n, logged.String())
		}
		// What the database refuses every time must not come back at all.
		store.err = domain.ErrBehaviourRefused
		if err := sendBehaviour(s, event(3), "3"); !unread && (err != nil || *admitted != 3) {
			t.Fatalf("%v, %d rows admitted", err, *admitted)
		}
	}
}

func TestBehaviourCacheTimes(t *testing.T) {
	store := &askedBehaviour{}
	s, _ := behaviourIngest(store)
	send := func(ev TraceEventPayload, calls int) {
		t.Helper()
		if err := sendBehaviour(s, ev, ""); err != nil {
			t.Fatal(err)
		}
		if store.calls != calls {
			t.Fatalf("%d store calls, want %d", store.calls, calls)
		}
	}
	age := func(key string, by func(*behaviourKnown)) {
		s.behaviour.known.Update(key, func(k *behaviourKnown, _ bool) { by(k) })
	}

	// A known service is asked for again after a while, so that another control plane's writes count.
	plain := TraceEventPayload{EventName: "exec_exit", Category: "process", Unit: "app.service", Comm: "foo", ExePath: "/usr/bin/foo", PID: 3}
	send(plain, 1)
	send(plain, 1)
	age("host\x00app.service", func(k *behaviourKnown) { k.at = k.at.Add(-behaviourKnownFor) })
	send(plain, 2)

	// An accepted entry is left alone for a short time only, so that taking the accept back counts soon.
	store.accepted = true
	send(curlByPHP(), 3)
	send(curlByPHP(), 3)
	curl := tracefilter.ListKey{Service: "php-fpm.service", Question: tracefilter.QuestionStart, Target: "curl"}
	age(entryCacheKey("host", curl), func(k *behaviourKnown) { k.at = k.at.Add(-behaviourAcceptedFor) })
	send(curlByPHP(), 4)
}
