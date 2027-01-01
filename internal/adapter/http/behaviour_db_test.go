package httpadapter

// What the services of a host do, from ingest to the incidents and the API (TEST_DB_URL).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/wafio/wafio-cp-backend/internal/adapter/http/handlers"
	"github.com/wafio/wafio-cp-backend/internal/application"
)

type behaviourHost struct {
	t               *testing.T
	f               *dbFixture
	svc             *application.HostTelemetryIngest
	hostID, agentID string
}

var behaviourPID atomic.Int64

func newBehaviourHost(t *testing.T, f *dbFixture) *behaviourHost {
	t.Helper()
	h := &behaviourHost{t: t, f: f, svc: handlers.NewHostTelemetryIngest(f.repo)}
	h.hostID, h.agentID = f.fleetHost(t, "beh-"+uuid.NewString()[:8])
	if err := f.repo.DetectionRules.EnsureBuiltinRules(context.Background(), f.project, h.hostID); err != nil {
		t.Fatal(err)
	}
	return h
}

// ran is the successful return of an exec of file in unit, by a program named parent.
func ran(unit, parent, file string) application.TraceEventPayload {
	pid := int(behaviourPID.Add(1)) + 1000
	name := file[strings.LastIndexByte(file, '/')+1:]
	return application.TraceEventPayload{
		EventName: "exec_exit", Category: "process", Unit: unit, UID: 33, Comm: name, ParentComm: parent,
		ExePath: file, ExeOnHost: true, PID: pid, PPID: 900, ProcessStartNS: strconv.Itoa(pid),
	}
}

// asked is the attempt of the exec that returned ran, made by the program at from.
func asked(back application.TraceEventPayload, from, args string) application.TraceEventPayload {
	ev := back
	ev.EventName, ev.Filename, ev.Args, ev.ExePath, ev.Comm = "execve", back.ExePath, args, from, back.ParentComm
	return ev
}

// curlFromPHP is the two events of PHP starting curl.
func curlFromPHP() []application.TraceEventPayload {
	back := ran("php8.3-fpm.service", "php-fpm8.3", "/usr/bin/curl")
	return []application.TraceEventPayload{asked(back, "/usr/sbin/php-fpm8.3", "http://example.invalid"), back}
}

func (h *behaviourHost) send(events ...application.TraceEventPayload) {
	h.t.Helper()
	if err := h.ingest(h.svc, events); err != nil {
		h.t.Fatal(err)
	}
}

func (h *behaviourHost) ingest(svc *application.HostTelemetryIngest, events []application.TraceEventPayload) error {
	for i := range events {
		events[i].EventID = uuid.NewString()
		if events[i].Timestamp == "" {
			events[i].Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
		}
	}
	body, err := json.Marshal(map[string]any{"batch_id": uuid.NewString(), "trace_events": events})
	if err != nil {
		return err
	}
	return svc.IngestJSON(context.Background(), h.f.project, h.agentID, h.hostID, body)
}

// age makes every service of the host look as if it had been watched for days.
func (h *behaviourHost) age(days int) {
	h.exec(`UPDATE behaviour_services SET watched_since = now() - make_interval(days => $2) WHERE host_id = $1`, h.hostID, days)
}

func (h *behaviourHost) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.f.repo.DB.Exec(context.Background(), sql, args...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *behaviourHost) one(sql string, args ...any) string {
	h.t.Helper()
	var out string
	if err := h.f.repo.DB.QueryRow(context.Background(), sql, args...).Scan(&out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// incidents are the behaviour incidents of the host's agent, oldest first:
// "behaviour comm target events status".
func (h *behaviourHost) incidents() []string {
	h.t.Helper()
	rows, err := h.f.repo.DB.Query(context.Background(), `SELECT concat_ws(' ', behaviour, comm, COALESCE(exe_path,'-'), event_count, status)
		FROM host_incidents WHERE agent_id = $1 AND behaviour IS NOT NULL ORDER BY first_seen_at, id`, h.agentID)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *behaviourHost) want(incidents ...string) {
	h.t.Helper()
	if got := h.incidents(); !slices.Equal(got, incidents) {
		h.t.Fatalf("incidents:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(incidents, "\n"))
	}
}

func (h *behaviourHost) sample() string {
	return h.one(`SELECT sample_description FROM host_incidents WHERE agent_id = $1 AND behaviour IS NOT NULL ORDER BY last_seen_at DESC LIMIT 1`, h.agentID)
}

// entries are the entries of the host as the API lists them: target to state.
func (h *behaviourHost) entries(query string) (states, ids map[string]string, page map[string]any) {
	h.t.Helper()
	r := call(h.t, h.f.app, http.MethodGet, "/api/projects/"+h.f.project+"/host/behaviour?host_id="+h.hostID+query, h.f.tokens["viewer"], nil)
	if r.status != http.StatusOK {
		h.t.Fatalf("list: %d %s", r.status, r.raw)
	}
	states, ids = map[string]string{}, map[string]string{}
	for _, raw := range r.body["data"].([]any) {
		e := raw.(map[string]any)
		states[e["target"].(string)], ids[e["target"].(string)] = e["state"].(string), e["id"].(string)
	}
	return states, ids, r.body
}

// accept accepts entries and returns the accept ids and how many incidents were resolved.
func (h *behaviourHost) accept(allHosts bool, entryIDs ...string) (accepts []string, resolved int) {
	h.t.Helper()
	r := call(h.t, h.f.app, http.MethodPost, "/api/projects/"+h.f.project+"/host/behaviour/accept", h.f.tokens["memberA"],
		map[string]any{"entry_ids": entryIDs, "all_hosts": allHosts})
	if r.status != http.StatusOK {
		h.t.Fatalf("accept: %d %s", r.status, r.raw)
	}
	for _, a := range r.body["accepts"].([]any) {
		accepts = append(accepts, a.(map[string]any)["id"].(string))
	}
	return accepts, len(r.body["resolved_incidents"].([]any))
}

func TestDBBehaviourNewAfterLearning(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	start := func(file string) { h.send(ran("app.service", "app", file)) }

	start("/usr/bin/foo")
	h.want()
	h.age(8)
	start("/usr/bin/foo")
	h.want()
	// A service that is coming up: a new start the checks do not look for is learned.
	fresh := ran("app.service", "app", "/usr/bin/setup")
	fresh.UnitFresh = true
	h.send(fresh)
	h.want()
	start("/usr/bin/bar")
	h.want("group app.service /usr/bin/bar 1 open")
	if got, want := h.sample(), "app.service started /usr/bin/bar. First seen today, the service has been watched for 8 days."; got != want {
		t.Fatalf("text %q, want %q", got, want)
	}
	// A second new program joins the incident; the same one again is only counted.
	start("/usr/bin/baz")
	start("/usr/bin/bar")
	h.want("group app.service /usr/bin/bar 3 open")
	if got, want := h.sample(), "app.service started 2 programs it had not started before: /usr/bin/bar, /usr/bin/baz. The service has been watched for 8 days."; got != want {
		t.Fatalf("text %q, want %q", got, want)
	}

	states, ids, _ := h.entries("")
	if states["/usr/bin/foo"] != "learned" || states["/usr/bin/bar"] != "new" || states["/usr/bin/baz"] != "new" {
		t.Fatalf("states %v", states)
	}
	list := call(t, f.app, http.MethodGet, "/api/projects/"+f.project+"/host/incidents?host_id="+h.hostID, f.tokens["viewer"], nil)
	incident := list.body["incidents"].([]any)[0].(map[string]any)
	if refs, _ := incident["behaviour_entries"].([]any); incident["behaviour"] != "group" || len(refs) != 2 {
		t.Fatalf("incident %s", list.raw)
	}
	if _, _, page := h.entries("&incident_id=" + incident["id"].(string)); page["total"] != float64(2) {
		t.Fatalf("entries of the incident: %v", page)
	}

	// Accepting one silences that one and nothing wider; accepting both resolves the incident.
	accepts, resolved := h.accept(false, ids["/usr/bin/bar"])
	if len(accepts) != 1 || resolved != 0 {
		t.Fatalf("accept one of two: %v %d", accepts, resolved)
	}
	if again, _ := h.accept(false, ids["/usr/bin/bar"]); len(again) != 0 {
		t.Fatalf("accepting twice made %v", again)
	}
	start("/usr/bin/bar")
	h.want("group app.service /usr/bin/bar 3 open")
	if _, resolved := h.accept(false, ids["/usr/bin/baz"]); resolved != 1 {
		t.Fatalf("accept the other: %d resolved", resolved)
	}
	start("/usr/bin/bar")
	start("/usr/bin/baz")
	h.want("group app.service /usr/bin/bar 3 resolved")
	if states, _, _ := h.entries(""); states["/usr/bin/bar"] != "accepted" {
		t.Fatalf("states %v", states)
	}

	// Taking the accept back makes it report again, once. This control plane may leave the entry alone for
	// a minute more; one that just started does not.
	h.svc = handlers.NewHostTelemetryIngest(f.repo)
	r := call(t, f.app, http.MethodDelete, "/api/projects/"+f.project+"/host/behaviour/accepts/"+accepts[0], f.tokens["memberA"], nil)
	if r.status != http.StatusOK {
		t.Fatalf("take back: %d %s", r.status, r.raw)
	}
	start("/usr/bin/bar")
	start("/usr/bin/bar")
	h.want("group app.service /usr/bin/bar 3 resolved", "group app.service /usr/bin/bar 2 open")
	// A new downloader is not one of the harmless starts that share an incident.
	start("/usr/bin/curl")
	h.want("group app.service /usr/bin/bar 3 resolved", "group app.service /usr/bin/bar 2 open", "one app.service curl 1 open")

	for action, want := range map[string]int{"behaviour.accepted": 2, "behaviour.accept_removed": 1, "incident.resolved": 1} {
		if got := f.auditCount(t, "agent_audit", action, f.userIDs["memberA"]); got != want {
			t.Errorf("%s: %d audit rows, want %d", action, got, want)
		}
	}
}

// freshStarted is a successful start, ago before now, in a unit the agent saw begin.
func freshStarted(unit, file string, ago time.Duration) application.TraceEventPayload {
	ev := ran(unit, "systemd", file)
	ev.UID, ev.UnitFresh, ev.Timestamp = 0, true, time.Now().Add(-ago).UTC().Format(time.RFC3339Nano)
	return ev
}

func TestDBBehaviourFreshStarts(t *testing.T) {
	f := newDBFixture(t)
	const day = 24 * time.Hour

	// A timer has a new unit at every run: all of them are fresh.
	timer := newBehaviourHost(t, f)
	run := func(ago time.Duration, file string) { timer.send(freshStarted("sync.service", file, ago)) }
	run(9*day, "/usr/bin/rsync")
	timer.age(9)
	run(8*day, "/usr/bin/rsync")
	run(25*time.Hour, "/usr/bin/rsync")
	run(time.Hour, "/usr/bin/rsync")
	timer.want()
	// Also the later events of one run, in whatever batch they come.
	run(20*time.Second, "/usr/bin/rsync")
	run(10*time.Second, "/usr/bin/miner")
	run(0, "/usr/bin/xmrig")
	timer.want("group sync.service /usr/bin/miner 2 open")

	// A service that restarts now and then keeps the grace.
	mail := newBehaviourHost(t, f)
	restart := func(ago time.Duration, files ...string) {
		var events []application.TraceEventPayload
		for _, file := range files {
			events = append(events, freshStarted("postfix@-.service", file, ago))
		}
		mail.send(events...)
	}
	restart(10*day, "/usr/sbin/postsuper")
	mail.age(10)
	restart(day, "/usr/sbin/postsuper", "/usr/sbin/postlog")
	// The same start, told late and by another control plane.
	mail.svc = handlers.NewHostTelemetryIngest(f.repo)
	restart(day+10*time.Second, "/usr/sbin/postconf")
	mail.want()
	// The next day it learns nothing more, and what it learned yesterday stays quiet.
	restart(20*time.Second, "/usr/sbin/postsuper", "/usr/sbin/postlog", "/usr/sbin/postconf")
	mail.want()
	// An older start that arrives after a newer one gets no grace and does not move the newest one back.
	restart(3*day, "/usr/sbin/postmap")
	mail.want("group postfix@-.service /usr/sbin/postmap 1 open")
	restart(0, "/usr/sbin/postqueue")
	mail.want("group postfix@-.service /usr/sbin/postmap 2 open")

	// Another host's starts do not count for this one.
	other := newBehaviourHost(t, f)
	other.send(freshStarted("sync.service", "/usr/bin/rsync", 10*day))
	other.age(10)
	other.send(freshStarted("sync.service", "/usr/bin/miner", 0))
	other.want()
}

// The week of a user's systemd begins with the first start of one that is seen: that of a login from before
// the agent shows nothing of what the next one starts.
func TestDBBehaviourUserManager(t *testing.T) {
	f := newDBFixture(t)
	const unit = "user@1000.service"
	h := newBehaviourHost(t, f)
	h.send(ran(unit, "systemd", "/usr/bin/rsync"))
	h.age(9)
	h.send(freshStarted(unit, "/usr/bin/gawk", 0), freshStarted(unit, "/usr/bin/gpgconf", 0))
	h.send(ran(unit, "systemd", "/usr/bin/gpg-agent")) // later than its first minute
	h.want()

	// It begins once. What a later one starts is learned as that of any service.
	h.age(9)
	h.exec(`UPDATE behaviour_services SET last_fresh_at = now() - interval '9 days', grace_began_at = now() - interval '9 days', graced_at = now() - interval '9 days' WHERE host_id = $1`, h.hostID)
	h.send(freshStarted(unit, "/usr/bin/of-an-update", 0))
	h.want()
	h.send(ran(unit, "systemd", "/usr/bin/miner"))
	h.want("group user@*.service /usr/bin/miner 1 open")

	// The week of another service begins with the first that is seen of it.
	h.send(ran("app.service", "systemd", "/usr/bin/id"))
	h.age(9)
	h.send(freshStarted("app.service", "/usr/bin/id", 0))
	h.send(ran("app.service", "systemd", "/usr/bin/miner"))
	h.want("group user@*.service /usr/bin/miner 1 open", "group app.service /usr/bin/miner 1 open")
}

// The first stop or reload of a service can bring many new programs at once.
func TestDBBehaviourStopOfAServiceIsOneIncident(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	h.send(ran("postfix@-.service", "master", "/usr/lib/postfix/sbin/qmgr"))
	h.age(8)
	var stop []application.TraceEventPayload
	for _, name := range []string{"postsuper", "postqueue", "postconf", "postlog", "postalias", "postmap"} {
		ev := ran("postfix@-.service", "postfix-script", "/usr/sbin/"+name)
		ev.UID = 0
		stop = append(stop, ev)
	}
	h.send(stop...)
	h.want("group postfix@-.service /usr/sbin/postsuper 6 open")
}

func TestDBBehaviourCheckReportsWhileLearning(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)

	// The attempt and the return of one exec are one report.
	h.send(curlFromPHP()...)
	h.want("one php8.3-fpm.service curl 1 open")
	if got := h.sample(); got != "php8.3-fpm.service started curl." {
		t.Fatalf("text %q", got)
	}
	// Also when they come in two batches.
	events := curlFromPHP()
	h.send(events[0])
	h.send(events[1])
	h.want("one php8.3-fpm.service curl 2 open")
	if states, _, _ := h.entries(""); states["curl"] != "learned" {
		t.Fatalf("states %v", states)
	}
	rule := h.one(`SELECT id::text FROM trace_detection_rules WHERE host_id = $1 AND built_in AND name = 'PHP, Apache, PostgreSQL or mail starts a tool'`, h.hostID)
	if hits := h.one(`SELECT hit_count::text FROM trace_detection_rules WHERE id = $1`, rule); hits == "0" {
		t.Fatal("no hit counted")
	}

	// With the check off, a downloader seen while learning is only listed to be looked at.
	r := call(t, f.app, http.MethodPost, "/api/projects/"+f.project+"/host/trace/rules/"+rule+"/toggle?host_id="+h.hostID, f.tokens["memberA"], nil)
	if r.status != http.StatusOK {
		t.Fatalf("toggle: %d %s", r.status, r.raw)
	}
	back := ran("php8.3-fpm.service", "php-fpm8.3", "/usr/bin/wget")
	h.send(asked(back, "/usr/sbin/php-fpm8.3", "-q"), back)
	h.want("one php8.3-fpm.service curl 2 open")
	states, _, page := h.entries("")
	if states["wget"] != "please_check" || page["please_check"] != float64(1) {
		t.Fatalf("states %v, please_check %v", states, page["please_check"])
	}

	// A busybox link: the attempt names the link and the return the applet. It is still one report.
	link := func() (attempt, back application.TraceEventPayload) {
		back = ran("nginx.service", "nginx", "/bin/busybox")
		back.Comm, back.AskedPath = "ls", "/bin/ls"
		attempt = asked(back, "/usr/sbin/nginx", "-l")
		attempt.Filename = "/bin/ls"
		return attempt, back
	}
	first, second := link()
	h.send(first, second)
	first, second = link()
	h.send(first)
	h.send(second)
	h.want("one php8.3-fpm.service curl 2 open", "one nginx.service /bin/ls 2 open")
	states, ids, _ := h.entries("")
	if _, two := states["busybox ls"]; two {
		t.Fatalf("one exec made two entries: %v", states)
	}
	if _, resolved := h.accept(false, ids["/bin/ls"]); resolved != 1 {
		t.Fatalf("accept: %d resolved", resolved)
	}
	first, second = link()
	h.send(first, second)
	h.want("one php8.3-fpm.service curl 2 open", "one nginx.service /bin/ls 2 resolved")
}

func TestDBBehaviourOnlyRecordsUntilSwitchedOn(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	p := "/api/projects/" + f.project
	alerts := func(on bool) {
		t.Helper()
		r := call(t, f.app, http.MethodPut, p, f.tokens["memberA"], map[string]any{"name": "contract", "behaviour_alerts": on})
		if r.status != http.StatusOK {
			t.Fatalf("switch: %d %s", r.status, r.raw)
		}
		if got := call(t, f.app, http.MethodGet, p, f.tokens["viewer"], nil); got.body["behaviour_alerts"] != on {
			t.Fatalf("project: %s", got.raw)
		}
	}
	alerts(false)
	h.send(curlFromPHP()...)
	h.want()
	if states, _, page := h.entries(""); page["alerts"] != false || page["would_report"] != float64(1) || states["curl"] != "learned" {
		t.Fatalf("%v %v", states, page)
	}
	if meta := h.one(`SELECT metadata->'behaviour_alerts'->>'new' FROM agent_audit WHERE project_id = $1 AND action = 'project.updated' ORDER BY created_at DESC LIMIT 1`, f.project); meta != "false" {
		t.Fatalf("audit %q", meta)
	}
	alerts(true)
	h.send(curlFromPHP()...)
	h.want("one php8.3-fpm.service curl 1 open")
}

// Two control planes on one database: one entry, one incident, every event counted.
func TestDBBehaviourTwoControlPlanes(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	other := handlers.NewHostTelemetryIngest(f.repo)
	h.send(ran("app.service", "app", "/usr/bin/foo"))
	h.age(8)
	for round := range 5 {
		var batches [2][]application.TraceEventPayload
		for i := range batches {
			batches[i] = append(curlFromPHP(), ran("app.service", "app", fmt.Sprintf("/usr/bin/tool-%c", 'a'+round)))
		}
		var wg sync.WaitGroup
		for i, svc := range []*application.HostTelemetryIngest{h.svc, other} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := h.ingest(svc, batches[i]); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	}
	got := h.incidents()
	slices.Sort(got)
	if want := []string{"group app.service /usr/bin/tool-a 10 open", "one php8.3-fpm.service curl 10 open"}; !slices.Equal(got, want) {
		t.Fatalf("incidents %q, want %q", got, want)
	}
	if n := h.one(`SELECT count(*)::text FROM behaviour_entries WHERE host_id = $1`, h.hostID); n != "7" {
		t.Fatalf("%s entries, want foo, curl and five tools", n)
	}
}

// Many services at once, and what a full list does.
func TestDBBehaviourLimits(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	var events []application.TraceEventPayload
	for i := range 200 {
		events = append(events, ran(fmt.Sprintf("svc-%c%c.service", 'a'+i/26, 'a'+i%26), "x", "/usr/bin/foo"))
	}
	began := time.Now()
	h.send(events...)
	t.Logf("200 new services in one batch: %v", time.Since(began))
	if n := h.one(`SELECT count(*)::text FROM behaviour_entries WHERE host_id = $1`, h.hostID); n != "200" {
		t.Fatalf("%s entries for 200 services", n)
	}

	// While the service is learned, a full list means there is none: it reports nothing later.
	h.fill("svc-aa.service", 199)
	h.send(ran("svc-aa.service", "x", "/usr/bin/one-more"))
	h.age(8)
	h.send(ran("svc-aa.service", "x", "/usr/bin/later"))
	h.want()
	_, _, page := h.entries("")
	if u, _ := page["unlisted"].([]any); len(u) != 1 || u[0].(map[string]any)["service"] != "svc-aa.service" {
		t.Fatalf("unlisted %v", page["unlisted"])
	}

	// A list that fills after learning reports each new thing in one incident that cannot accept.
	h.fill("svc-ab.service", 199)
	h.send(ran("svc-ab.service", "x", "/usr/bin/extra-a"))
	h.send(ran("svc-ab.service", "x", "/usr/bin/extra-b"))
	h.want("overflow svc-ab.service - 2 open")
	if got := h.sample(); !strings.Contains(got, "/usr/bin/extra-b") || !strings.HasSuffix(got, " Its list is full.") {
		t.Fatalf("text %q", got)
	}

	// The host has a limit too.
	h.fill("svc-ac.service", 2000)
	h.send(ran("svc-ad.service", "x", "/usr/bin/extra"))
	h.want("overflow svc-ab.service - 2 open", "overflow svc-ad.service - 1 open")
}

func TestDBBehaviourAccessAndAllHosts(t *testing.T) {
	f := newDBFixture(t)
	first, second := newBehaviourHost(t, f), newBehaviourHost(t, f)
	p := "/api/projects/" + f.project + "/host/behaviour"
	first.send(curlFromPHP()...)
	_, ids, _ := first.entries("")

	body := map[string]any{"entry_ids": []string{ids["curl"]}, "all_hosts": true}
	for name, c := range map[string]struct {
		method, path, as string
		body             any
		status           int
	}{
		"a viewer accepts":          {http.MethodPost, p + "/accept", "viewer", body, 403},
		"a viewer takes back":       {http.MethodDelete, p + "/accepts/" + uuid.NewString(), "viewer", nil, 403},
		"an outsider reads":         {http.MethodGet, p, "outsider", nil, 404},
		"no ids":                    {http.MethodPost, p + "/accept", "memberA", map[string]any{"entry_ids": []string{}}, 400},
		"not an id":                 {http.MethodPost, p + "/accept", "memberA", map[string]any{"entry_ids": []string{"curl"}}, 400},
		"one id that is no entry":   {http.MethodPost, p + "/accept", "memberA", map[string]any{"entry_ids": []string{ids["curl"], uuid.NewString()}}, 404},
		"another project's entry":   {http.MethodPost, "/api/projects/" + f.other + "/host/behaviour/accept", "memberB", body, 404},
		"a state that is not one":   {http.MethodGet, p + "?state=bad", "viewer", nil, 400},
		"a host of another project": {http.MethodGet, p + "?host_id=" + uuid.NewString(), "viewer", nil, 404},
	} {
		if r := call(t, f.app, c.method, c.path, f.tokens[c.as], c.body); r.status != c.status {
			t.Errorf("%s: %d %s, want %d", name, r.status, r.raw, c.status)
		}
	}
	if states, _, _ := first.entries(""); states["curl"] != "learned" {
		t.Fatalf("a refused request accepted: %v", states)
	}

	accepts, resolved := first.accept(true, ids["curl"])
	if len(accepts) != 1 || resolved != 1 {
		t.Fatalf("accept for all hosts: %v %d", accepts, resolved)
	}
	first.send(curlFromPHP()...)
	second.send(curlFromPHP()...)
	first.want("one php8.3-fpm.service curl 1 resolved")
	second.want()
	_, _, page := second.entries("")
	if all, _ := page["project_accepts"].([]any); len(all) != 1 {
		t.Fatalf("project accepts %v", page["project_accepts"])
	}
	if r := call(t, f.app, http.MethodDelete, "/api/projects/"+f.other+"/host/behaviour/accepts/"+accepts[0], f.tokens["memberB"], nil); r.status != 404 {
		t.Fatalf("take back through another project: %d %s", r.status, r.raw)
	}
}

func TestDBBehaviourConditionIsBuiltInOnly(t *testing.T) {
	f := newDBFixture(t)
	h := newBehaviourHost(t, f)
	rules := "/api/projects/" + f.project + "/host/trace/rules"
	mine := map[string]any{"host_id": h.hostID, "name": "mine", "action": "escalate", "severity_override": 3,
		"conditions": []map[string]any{{"field": "behaviour", "op": "eq", "value": "script_host"}}}
	refused := func(r testResponse) {
		t.Helper()
		if msg, _ := r.body["error"].(string); r.status != 400 || r.body["code"] != "INVALID_RULE" || !strings.Contains(msg, "built-in rules only") {
			t.Fatalf("%d %s", r.status, r.raw)
		}
	}
	refused(call(t, f.app, http.MethodPost, rules, f.tokens["memberA"], mine))
	plain := call(t, f.app, http.MethodPost, rules, f.tokens["memberA"], map[string]any{"host_id": h.hostID, "name": "plain", "action": "tag",
		"conditions": []map[string]any{{"field": "comm", "op": "eq", "value": "nc"}}})
	if plain.status != 201 {
		t.Fatalf("create: %d %s", plain.status, plain.raw)
	}
	id, _ := plain.body["id"].(string)
	refused(call(t, f.app, http.MethodPut, rules+"/"+id+"?host_id="+h.hostID, f.tokens["memberA"], mine))
}
