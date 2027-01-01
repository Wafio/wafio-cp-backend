package httpadapter

// The harder cases of what the services of a host do: one exec told twice, limits, failed calls, locks
// (TEST_DB_URL).

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/application"
	"github.com/wafio/wafio-cp-backend/internal/domain"
)

const phpUnit = "php8.3-fpm.service"

const (
	fromPHP = "/usr/sbin/php-fpm8.3"
	fromApp = "/usr/bin/app"
)

// python is the two events of the program at from running python3 with args in unit.
func python(unit, from, args string) []application.TraceEventPayload {
	back := ran(unit, from[strings.LastIndexByte(from, '/')+1:], "/usr/bin/python3.12")
	back.Comm = "python3"
	attempt := asked(back, from, args)
	attempt.Filename = "/usr/bin/python3"
	return []application.TraceEventPayload{attempt, back}
}

// dialled is a connection a program of unit opens.
func dialled(unit, file, addr string, port int) application.TraceEventPayload {
	ev := ran(unit, "app", file)
	ev.EventName, ev.Category, ev.AddrFamily, ev.Addr, ev.Port = "connect", "network", 2, addr, port
	return ev
}

// fill adds n entries to a service that the host already watches.
func (h *behaviourHost) fill(service string, n int) {
	h.t.Helper()
	h.exec(`INSERT INTO behaviour_entries (project_id, host_id, service, question, target, state)
		SELECT $1, $2, $3, 'start', '/usr/bin/filler-' || gen_random_uuid(), 'learned' FROM generate_series(1, $4::int)`, h.f.project, h.hostID, service, n)
}

// act acknowledges or resolves the host's open behaviour incidents.
func (h *behaviourHost) act(action string) {
	h.t.Helper()
	id := h.one(`SELECT id::text FROM host_incidents WHERE agent_id = $1 AND behaviour IS NOT NULL AND status = 'open'`, h.agentID)
	r := call(h.t, h.f.app, http.MethodPost, "/api/projects/"+h.f.project+"/host/incidents/"+id+"/"+action+"?host_id="+h.hostID, h.f.tokens["memberA"], nil)
	if r.status != http.StatusOK {
		h.t.Fatalf("%s: %d %s", action, r.status, r.raw)
	}
}

func (h *behaviourHost) sampleOf(target string) string {
	h.t.Helper()
	return h.one(`SELECT sample_description FROM host_incidents WHERE agent_id = $1 AND exe_path = $2`, h.agentID, target)
}

func TestDBBehaviourScriptIsOneEntry(t *testing.T) {
	f := newDBFixture(t)
	entries := func(h *behaviourHost, want ...string) map[string]string {
		t.Helper()
		states, ids, _ := h.entries("")
		if len(states) != len(want) {
			t.Fatalf("entries %v, want %v", states, want)
		}
		for _, target := range want {
			if states[target] == "" {
				t.Fatalf("entries %v, want %v", states, want)
			}
		}
		return ids
	}

	// Accepting the temporary file does not accept the interpreter that ran it.
	php := newBehaviourHost(t, f)
	php.send(python(phpUnit, fromPHP, "/tmp/report.py")...)
	php.want("one " + phpUnit + " temporary file 1 open")
	ids := entries(php, "temporary file")
	if _, resolved := php.accept(false, ids["temporary file"]); resolved != 1 {
		t.Fatalf("%d resolved", resolved)
	}
	php.send(python(phpUnit, fromPHP, "/tmp/report.py")...)
	php.send(python(phpUnit, fromPHP, "-c pass")...)
	php.want("one "+phpUnit+" temporary file 1 resolved", "one "+phpUnit+" python 1 open")

	// Learning the script in the first week does not teach the interpreter.
	app := newBehaviourHost(t, f)
	app.send(python("app.service", fromApp, "/tmp/report.py")...)
	entries(app, "temporary file")
	app.age(8)
	app.send(python("app.service", fromApp, "-c pass")...)
	app.want("one app.service temporary file 1 open", "group app.service python 1 open")

	// Also when the return comes in a batch of its own.
	two := newBehaviourHost(t, f)
	events := python("app.service", fromApp, "/tmp/report.py")
	two.send(events[0])
	two.send(events[1])
	two.want("one app.service temporary file 1 open")
	entries(two, "temporary file")
}

func TestDBBehaviourConnectionsDoNotFillTheList(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(ran("app.service", "app", "/usr/bin/foo"))
	var events []application.TraceEventPayload
	for i := range 220 {
		events = append(events, dialled("app.service", "/usr/bin/foo", fmt.Sprintf("10.0.%d.%d", i/200, i%200+1), 5432))
	}
	h.send(events...)
	if _, _, page := h.entries(""); len(page["unlisted"].([]any)) != 0 || page["total"] != float64(201) {
		t.Fatalf("unlisted %v, total %v; want none and foo with 200 connections", page["unlisted"], page["total"])
	}
	h.age(8)
	h.send(ran("app.service", "app", "/usr/bin/bar"))
	h.want("group app.service /usr/bin/bar 1 open")
}

func TestDBBehaviourCheckedThingOnAFullListCanBeAccepted(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(ran(phpUnit, "php-fpm8.3", "/usr/bin/foo"))
	h.fill(phpUnit, 199)
	h.age(8)
	h.send(python(phpUnit, fromPHP, "/tmp/build/run")...)
	h.want("one " + phpUnit + " temporary file 1 open")
	_, ids, _ := h.entries("&limit=500")
	if _, resolved := h.accept(false, ids["temporary file"]); resolved != 1 {
		t.Fatalf("%d resolved", resolved)
	}
	h.send(python(phpUnit, fromPHP, "/tmp/build/run")...)
	h.want("one " + phpUnit + " temporary file 1 resolved")
	// The room beyond the limit ends too.
	h.fill(phpUnit, 99)
	h.send(curlFromPHP()...)
	h.want("one "+phpUnit+" temporary file 1 resolved", "overflow "+phpUnit+" - 1 open")
}

func TestDBBehaviourFailedCalls(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	curl := func(ret int) {
		events := curlFromPHP()
		events[1].RetVal = ret
		h.send(events...)
	}
	// A search along PATH asks for files that are not there.
	curl(-2)
	h.want()
	if states, _, _ := h.entries(""); len(states) != 0 {
		t.Fatalf("entries %v", states)
	}
	curl(-13)
	if got := h.sampleOf("curl"); got != phpUnit+" tried to start curl." {
		t.Fatalf("text %q", got)
	}

	write := ran(phpUnit, "php-fpm8.3", "/usr/sbin/php-fpm8.3")
	write.EventName, write.Category, write.Filename, write.Flags, write.RetVal = "openat", "file", "/etc/cron.d/x", 65, -13
	h.send(write)
	if got := h.sampleOf("/etc/cron.d/x"); got != phpUnit+" tried to write /etc/cron.d/x." {
		t.Fatalf("text %q", got)
	}
	move := write
	move.EventName, move.Filename, move.Args, move.RetVal = "rename", "/var/www/y", "/etc/cron.d/y", -2
	h.send(move)
	if n := h.one(`SELECT count(*)::text FROM host_incidents WHERE agent_id = $1 AND exe_path = '/etc/cron.d/y'`, h.agentID); n != "0" {
		t.Fatal("a move of a file that is not there is reported")
	}

	connect := dialled(phpUnit, "/usr/bin/dash", "198.51.100.7", 4444)
	connect.RetVal = -111
	h.send(connect)
	if got, want := h.sample(), phpUnit+": dash tried to open a connection to 198.51.100.7:4444."; got != want {
		t.Fatalf("text %q, want %q", got, want)
	}
}

func TestDBBehaviourTextsHoldPathsOnly(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	back := ran("app.service", "sh", "/usr/bin/dash")
	back.Comm, back.AskedPath = "x.sh", "/tmp/x.sh"
	attempt := asked(back, "/usr/bin/dash", "--password=S3cret")
	attempt.Filename = "/tmp/x.sh"
	h.send(attempt, back)
	if got, want := h.sample(), "app.service started a file from a temporary folder (/tmp/x.sh). The program that ran is /usr/bin/dash."; got != want {
		t.Fatalf("text %q, want %q", got, want)
	}

	// Bytes the database or a terminal cannot take, in names a program chose.
	other := newBehaviourHost(t, f)
	ev := dialled(phpUnit, "/usr/bin/dash", "198.51.100.7", 4444)
	ev.Comm, ev.ParentComm = "sh\x00\x1b[2J", "php-fpm8.3"
	other.send(ev)
	if got := other.sample(); strings.ContainsAny(got, "\x00\x1b") || !strings.Contains(got, "198.51.100.7:4444") {
		t.Fatalf("text %q", got)
	}
}

func TestDBBehaviourAcknowledgedGroupTakesNoNewProgram(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	start := func(file string) { h.send(ran("app.service", "app", file)) }
	start("/usr/bin/foo")
	h.age(8)
	start("/usr/bin/bar")
	h.act("ack")
	start("/usr/bin/baz")
	start("/usr/bin/bar") // the same thing again stays where it is
	h.want("group app.service /usr/bin/bar 2 acknowledged", "group app.service /usr/bin/baz 1 open")
}

func TestDBBehaviourGroupWindow(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	start := func(file string) { h.send(ran("app.service", "app", file)) }
	start("/usr/bin/foo")
	h.age(8)
	start("/usr/bin/bar")
	h.exec(`UPDATE host_incidents SET first_seen_at = now() - interval '11 minutes' WHERE agent_id = $1`, h.agentID)
	start("/usr/bin/baz")
	h.want("group app.service /usr/bin/bar 1 open", "group app.service /usr/bin/baz 1 open")
}

// Starts that follow each other are one coming up, for ten minutes at most.
func TestDBBehaviourGraceFollowsStarts(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	start := func(ago time.Duration, file string) { h.send(freshStarted("app.service", file, ago)) }
	start(11*time.Minute, "/usr/bin/first")
	h.age(8)
	for i := 1; i <= 12; i++ {
		start(11*time.Minute-time.Duration(i)*55*time.Second, "/usr/bin/step-"+string(rune('a'+i-1)))
	}
	h.want("group app.service /usr/bin/step-k 2 open")
}

func TestDBBehaviourUnitsWithIDsAndForgottenServices(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	hook := func(id string) application.TraceEventPayload {
		return ran("snap.x.hook.configure."+id+".scope", "x", "/usr/bin/foo")
	}
	h.send(hook(uuid.NewString()), hook(uuid.NewString()), ran("old.service", "x", "/usr/bin/foo"), ran("kept.service", "x", "/usr/bin/foo"))
	services := func() string {
		return h.one(`SELECT string_agg(s.service || ' ' || (SELECT count(*) FROM behaviour_entries e WHERE e.host_id=s.host_id AND e.service=s.service), ', ' ORDER BY s.service)
			FROM behaviour_services s WHERE s.host_id = $1`, h.hostID)
	}
	if got, want := services(), "kept.service 1, old.service 1, snap.x.hook.configure.*.scope 1"; got != want {
		t.Fatalf("services %q, want %q", got, want)
	}
	h.age(8)
	h.exec(`UPDATE behaviour_services SET seen_at = now() - interval '91 days' WHERE host_id = $1`, h.hostID)
	h.svc = handlers.NewHostTelemetryIngest(f.repo)
	h.send(ran("kept.service", "x", "/usr/bin/foo"))
	// With room in the list, a service that is quiet for months keeps what it did.
	if got, want := services(), "kept.service 1, old.service 1, snap.x.hook.configure.*.scope 1"; got != want {
		t.Fatalf("services %q, want %q", got, want)
	}
	// One entry short of nearly full still keeps them.
	h.fill("kept.service", 1796)
	h.svc = handlers.NewHostTelemetryIngest(f.repo)
	h.send(ran("kept.service", "x", "/usr/bin/foo"))
	if got, want := services(), "kept.service 1797, old.service 1, snap.x.hook.configure.*.scope 1"; got != want {
		t.Fatalf("services %q, want %q", got, want)
	}
	h.fill("kept.service", 1)
	h.svc = handlers.NewHostTelemetryIngest(f.repo)
	h.send(ran("kept.service", "x", "/usr/bin/foo"), ran("old.service", "x", "/usr/bin/foo"))
	if got, want := services(), "kept.service 1798, old.service 1"; got != want {
		t.Fatalf("services %q, want %q", got, want)
	}
	// The one that came back in this batch is the one it was, not a new one.
	if n := h.one(`SELECT count(*)::text FROM behaviour_services WHERE host_id = $1 AND watched_since < now() - interval '7 days'
		AND seen_at > now() - interval '1 day'`, h.hostID); n != "2" {
		t.Fatalf("%s services kept and seen today", n)
	}
}

func TestDBBehaviourTakesAnIncidentWithItsKey(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(curlFromPHP()...)
	// As after a downgrade and an upgrade: the incident is there, what it is and reports is not.
	h.exec(`UPDATE host_incidents SET behaviour = NULL WHERE agent_id = $1`, h.agentID)
	h.exec(`DELETE FROM behaviour_incident_entries WHERE incident_id IN (SELECT id FROM host_incidents WHERE agent_id = $1)`, h.agentID)
	h.send(curlFromPHP()...)
	h.want("one " + phpUnit + " curl 2 open")
}

func TestDBBehaviourRepeatsAfterAResolve(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(curlFromPHP()...)
	h.act("resolve")
	// The host's clock does not say whether an event is new to the control plane.
	events := curlFromPHP()
	for i := range events {
		events[i].Timestamp = time.Now().Add(-7 * time.Hour).UTC().Format(time.RFC3339Nano)
	}
	h.send(events...)
	h.want("one "+phpUnit+" curl 1 resolved", "one "+phpUnit+" curl 1 open")

	// An incident resolved while its batch is judged takes nothing more: a new one opens.
	id := h.one(`SELECT id::text FROM host_incidents WHERE agent_id = $1 AND status = 'open'`, h.agentID)
	err := f.repo.Behaviour.Behaviour(context.Background(), domain.BehaviourQuery{ProjectID: f.project, HostID: h.hostID, AgentID: h.agentID},
		func(*domain.BehaviourState) []*domain.BehaviourReport {
			h.exec(`UPDATE host_incidents SET status = 'resolved' WHERE id = $1`, id)
			return []*domain.BehaviourReport{{Incident: id, Kind: domain.BehaviourOne, Service: phpUnit,
				Technique: "T1059", Tactic: "Execution", Target: "curl", Text: "again", Count: 1}}
		})
	if err != nil {
		t.Fatal(err)
	}
	h.want("one "+phpUnit+" curl 1 resolved", "one "+phpUnit+" curl 1 resolved", "one "+phpUnit+" curl 1 open")
}

// A start told by a host whose clock runs ahead counts as one of now.
func TestDBBehaviourClockAhead(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(freshStarted("app.service", "/usr/bin/foo", -7*time.Hour))
	if ok := h.one(`SELECT (last_fresh_at <= now())::text FROM behaviour_services WHERE host_id = $1`, h.hostID); ok != "true" {
		t.Fatal("a start in the future was kept")
	}
}

func TestDBBehaviourTwentyOpenIncidentsOfAService(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(ran("nginx.service", "nginx", "/usr/sbin/nginx"))
	var events []application.TraceEventPayload
	for i := range 22 {
		ev := ran("nginx.service", "nginx", "/usr/sbin/nginx")
		ev.EventName, ev.Category, ev.Filename, ev.Flags = "openat", "file", "/etc/cron.d/job-"+string(rune('a'+i)), 65
		events = append(events, ev)
	}
	h.send(events...)
	if got := h.one(`SELECT count(*) FILTER (WHERE behaviour = 'one') || ' ' || count(*) FILTER (WHERE behaviour = 'overflow') || ' ' ||
		sum(event_count) FILTER (WHERE behaviour = 'overflow' AND exe_path IS NULL) FROM host_incidents WHERE agent_id = $1`, h.agentID); got != "20 1 2" {
		t.Fatalf("one, overflow and its events: %s, want 20 1 2", got)
	}
}

func TestDBBehaviourAcceptOfOneHostLeavesTheOther(t *testing.T) {
	f := newDBFixture(t)
	a, b := newBehaviourHost(t, f), newBehaviourHost(t, f)
	a.send(curlFromPHP()...)
	b.send(curlFromPHP()...)
	_, ids, _ := a.entries("")
	if _, resolved := a.accept(false, ids["curl"]); resolved != 1 {
		t.Fatalf("%d resolved", resolved)
	}
	a.send(curlFromPHP()...)
	b.send(curlFromPHP()...)
	a.want("one " + phpUnit + " curl 1 resolved")
	b.want("one " + phpUnit + " curl 2 open")
}

func TestDBBehaviourIncidentFilterHasNoProjectCounts(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(ran("app.service", "app", "/usr/bin/curl"))
	h.age(8)
	h.send(ran("app.service", "app", "/usr/bin/bar"))
	if _, _, page := h.entries(""); page["please_check"] != float64(1) {
		t.Fatalf("please_check %v", page["please_check"])
	}
	states, _, page := h.entries("&incident_id=" + h.one(`SELECT id::text FROM host_incidents WHERE agent_id = $1`, h.agentID))
	if len(states) != 1 || states["/usr/bin/bar"] != "new" || page["total"] != float64(1) || page["please_check"] != float64(0) || page["would_report"] != float64(0) {
		t.Fatalf("entries of the incident: %v %v", states, page)
	}
}

// heldLock holds the lock ingest takes for a host until release is called.
func heldLock(t *testing.T, f *dbFixture, hostID string) (tryOther func(string) bool, release func()) {
	t.Helper()
	ctx := context.Background()
	tx, err := f.repo.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(ctx) })
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('behaviour:'||$1,0))`, hostID); err != nil {
		t.Fatal(err)
	}
	return func(other string) (free bool) {
			t.Helper()
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('behaviour:'||$1,0))`, other).Scan(&free); err != nil {
				t.Fatal(err)
			}
			return free
		}, func() {
			t.Helper()
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
}

// Ingest and accept write under one lock for each host; an accept over several hosts takes them in order,
// so that two writers cannot wait for each other.
func TestDBBehaviourHostLocks(t *testing.T) {
	f := newDBFixture(t)
	a, b := newBehaviourHost(t, f), newBehaviourHost(t, f)
	if a.hostID > b.hostID {
		a, b = b, a
	}
	a.send(curlFromPHP()...)
	b.send(curlFromPHP()...)
	_, ids, _ := b.entries("")

	// waits runs do while the lock of a is held, and fails unless it waits for it.
	waits := func(name string, do func(), meanwhile func(tryOther func(string) bool)) {
		t.Helper()
		tryOther, release := heldLock(t, f, a.hostID)
		done := make(chan struct{})
		go func() {
			defer close(done)
			do()
		}()
		select {
		case <-done:
			t.Fatalf("%s did not wait for the lock of the host", name)
		case <-time.After(time.Second):
		}
		meanwhile(tryOther)
		release()
		<-done
	}
	waits("ingest", func() {
		if err := a.ingest(a.svc, []application.TraceEventPayload{ran("app.service", "app", "/usr/bin/foo")}); err != nil {
			t.Error(err)
		}
	}, func(func(string) bool) {})
	waits("accept", func() {
		r := call(t, f.app, http.MethodPost, "/api/projects/"+f.project+"/host/behaviour/accept", f.tokens["memberA"],
			map[string]any{"entry_ids": []string{ids["curl"]}, "all_hosts": true})
		if r.status != http.StatusOK {
			t.Errorf("accept: %d %s", r.status, r.raw)
		}
	}, func(tryOther func(string) bool) {
		if !tryOther(b.hostID) {
			t.Error("accept holds a later host while it waits for an earlier one")
		}
	})
}

// A value the database refuses costs its own entry; a failure that may pass sends the batch back.
func TestDBBehaviourFailedWrites(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.exec(`CREATE OR REPLACE FUNCTION behaviour_test_refuse() RETURNS trigger LANGUAGE plpgsql AS
		$$ BEGIN RAISE EXCEPTION 'refused by the test' USING ERRCODE = TG_ARGV[0]; END $$`)
	for target, code := range map[string]string{"/usr/bin/refused": "check_violation", "/usr/bin/later": "query_canceled"} {
		name := "behaviour_test_" + code
		h.exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON behaviour_entries FOR EACH ROW
			WHEN (NEW.host_id = '%s' AND NEW.target = '%s') EXECUTE FUNCTION behaviour_test_refuse('%s')`, name, uuid.MustParse(h.hostID), target, code))
		t.Cleanup(func() { h.exec(`DROP TRIGGER IF EXISTS ` + name + ` ON behaviour_entries`) })
	}
	start := func(files ...string) error {
		var events []application.TraceEventPayload
		for _, file := range files {
			events = append(events, ran("app.service", "app", file))
		}
		return h.ingest(h.svc, events)
	}
	if err := start("/usr/bin/foo", "/usr/bin/refused", "/usr/bin/bar"); err != nil {
		t.Fatalf("a refused value fails the batch: %v", err)
	}
	if states, _, _ := h.entries(""); len(states) != 2 || states["/usr/bin/foo"] == "" || states["/usr/bin/bar"] == "" {
		t.Fatalf("entries %v, want foo and bar", states)
	}
	h.age(8)
	if err := start("/usr/bin/refused", "/usr/bin/baz"); err != nil {
		t.Fatal(err)
	}
	h.want("group app.service /usr/bin/refused 2 open")
	if err := start("/usr/bin/later"); err == nil {
		t.Fatal("a cancelled write is taken as stored")
	}
}

// A start the list knows is checked again by what runs: a link can come to lead somewhere else.
func TestDBBehaviourKnownStartThatRunsSomethingElse(t *testing.T) {
	f := newDBFixture(t)
	for file, target := range map[string]string{"/tmp/x": "temporary file", "/usr/bin/curl": "curl"} {
		h := newBehaviourHost(t, f)
		tool := func(file string) []application.TraceEventPayload {
			back := ran(phpUnit, "php-fpm8.3", "/var/www/app/bin/tool")
			attempt := asked(back, fromPHP, "")
			back.AskedPath, back.ExePath, back.Comm = back.ExePath, file, path.Base(file)
			return []application.TraceEventPayload{attempt, back}
		}
		h.send(tool("/var/www/app/bin/tool")...)
		h.want()
		h.age(8)
		h.svc = handlers.NewHostTelemetryIngest(f.repo)
		h.send(tool(file)...)
		h.want("one " + phpUnit + " " + target + " 1 open")
		if states, _, _ := h.entries(""); states[target] == "" || states["/var/www/app/bin/tool"] == "" {
			t.Fatalf("entries %v", states)
		}
	}
}

// What one host or agent reports or accepts stays its own.
func TestDBBehaviourKeepsToItsHostAndAgent(t *testing.T) {
	f := newDBFixture(t)
	h, second := newBehaviourHost(t, f), newBehaviourHost(t, f)
	h.send(curlFromPHP()...)
	second.send(curlFromPHP()...)
	_, ids, _ := h.entries("")
	h.accept(false, ids["curl"])
	if states, _, _ := second.entries(""); states["curl"] == "accepted" || states["curl"] == "" {
		t.Fatalf("the other host's curl is %q", states["curl"])
	}

	// An agent that is enrolled again on a host opens its own incident for what is listed.
	again := *second
	again.agentID = f.registerAgent(t, "memberA", "beh-again-"+uuid.NewString()[:8], "host")
	second.exec(`UPDATE agents SET host_id = $1 WHERE id = $2`, second.hostID, again.agentID)
	again.send(curlFromPHP()...)
	again.want("one " + phpUnit + " curl 1 open")
	second.want("one " + phpUnit + " curl 1 open")

	// A group of new programs is one agent's.
	groups := []*behaviourHost{newBehaviourHost(t, f), newBehaviourHost(t, f)}
	for _, g := range groups {
		g.send(ran("app.service", "app", "/usr/bin/one"))
		g.age(8)
		g.svc = handlers.NewHostTelemetryIngest(f.repo)
		g.send(ran("app.service", "app", "/usr/bin/two"))
	}
	for _, g := range groups {
		g.want("group app.service /usr/bin/two 1 open")
	}

	// The list of a project holds nothing of another one, also when no host is asked for.
	h.exec(`UPDATE behaviour_entries SET project_id = $2 WHERE host_id = $1`, groups[0].hostID, f.other)
	r := call(t, f.app, http.MethodGet, "/api/projects/"+f.project+"/host/behaviour?limit=500", f.tokens["viewer"], nil)
	if r.status != http.StatusOK {
		t.Fatalf("list: %d %s", r.status, r.raw)
	}
	for _, raw := range r.body["data"].([]any) {
		if raw.(map[string]any)["host_id"] == groups[0].hostID {
			t.Fatalf("an entry of another project: %v", raw)
		}
	}
}

// The store keeps what has run in a service and when an entry was last seen.
func TestDBBehaviourKeepsKindAndLastSeen(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	send := func(events ...application.TraceEventPayload) {
		h.svc = handlers.NewHostTelemetryIngest(f.repo)
		h.send(events...)
	}
	send(ran("app.service", "x", "/usr/bin/foo"))
	send(ran("app.service", "php-fpm8.3", "/usr/bin/foo")) // PHP shows
	// From a program that shows no kind, curl is reported because PHP ran there.
	send(ran("app.service", "x", "/usr/bin/curl"))
	h.want("one app.service curl 1 open")

	h.exec(`UPDATE behaviour_entries SET last_seen_at = now() - interval '3 days' WHERE host_id = $1`, h.hostID)
	send(ran("app.service", "x", "/usr/bin/foo"))
	if n := h.one(`SELECT count(*)::text FROM behaviour_entries WHERE host_id = $1 AND target = '/usr/bin/foo'
		AND last_seen_at > now() - interval '1 day'`, h.hostID); n != "1" {
		t.Fatalf("%s entries seen today", n)
	}
}
