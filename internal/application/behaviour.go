package application

// What the services of a host do, compared with the checks of what a program may not do and with the list
// of what each service did while it was learned. An incident opens for what a check reports and for what is
// new after the learning week, until somebody accepts it.

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/lru"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

const (
	// The entries of a service and of a host, of starts and writes and, apart from them, of connections.
	behaviourServiceEntries = 200
	behaviourHostEntries    = 2000
	behaviourCheckedExtra   = 100 // what a check reports goes beyond them, so that it can be accepted
	behaviourNamed          = 10  // targets a group incident names
	behaviourSeverity       = 3   // high

	// behaviourKnownFor is how long ingest relies on what it knows of a service without asking the store,
	// so that what another control plane saw counts soon.
	behaviourKnownFor = 10 * time.Minute
	// behaviourAcceptedFor is how long an accepted entry is left alone, so that taking the accept back
	// counts soon.
	behaviourAcceptedFor = time.Minute
	// behaviourSameStart is how far apart the events of one start can be: the agent calls a unit fresh for
	// its first minute. Starts that follow each other this closely share one grace, of behaviourGraceMost
	// at most.
	behaviourSameStart = time.Minute
	behaviourGraceMost = 10 * time.Minute

	// What the agent reports of a failed call: the numbers of Linux.
	linuxENOENT, linuxENOTDIR, linuxEINPROGRESS = 2, 20, 115
)

// behaviourCache spares the store the events that change nothing: those of a known service whose entry is
// accepted, or was seen today and no check reports it.
type behaviourCache struct {
	once  sync.Once
	known *lru.Cache[behaviourKnown] // by host and service, and by host and entry
	// waiting holds, by agent and process, the attempts whose return can still come, a second time too when
	// its batch is refused: the next attempt of the process takes its place. It is of this control plane:
	// an attempt and a return that two of them receive can stay two incidents.
	waiting *lru.Cache[behaviourAttempt]
	logged  atomic.Int64 // when the last failure was logged, in unix nanoseconds
}

type behaviourAttempt struct {
	key      tracefilter.ListKey
	reported bool
	tid      int
	opener   string // what runs itself again from memory (tracefilter.OpenedBy)
	own      bool   // that is a container runtime of the host
	threads  []int  // the threads of the process with an exec whose return has not come
	ran      bool   // one of them has: no other thread is left
	answer   string // the return that answered it
}

func (c *behaviourCache) open() *behaviourCache {
	c.once.Do(func() {
		c.known = lru.New[behaviourKnown](65536)
		c.waiting = lru.New[behaviourAttempt](4096)
	})
	return c
}

type behaviourKnown struct {
	at       time.Time
	kind     tracefilter.ServiceKind // of a service
	unlisted bool                    // of a service
	accepted bool                    // of an entry
	fresh    time.Time               // of a service: its newest start
	began    time.Time               // of a service: the first start of its last grace
	graced   time.Time               // of a service: the newest start of its last grace
}

// behaviourEvent is one event of a batch that the store has to see.
type behaviourEvent struct {
	t       *TraceEventPayload
	row     int // in traceBatch.rows, -1 when the noise filter drops it
	service string
	kind    tracefilter.ServiceKind
	key     tracefilter.ListKey // the entry a report goes to
	listed  bool                // the list learns from this event
	process string

	// Of a return: the entry of the attempt of the same exec, the attempt itself when it is in this batch,
	// else whether a report of an earlier batch named it.
	earlier     tracefilter.ListKey
	attempt     *behaviourEvent
	toldEarlier bool
	ran         string // of an attempt: the program that ran, when its name is not the one asked for
	answered    bool   // of an attempt: its return is in this batch
	failed      bool   // of an attempt: its return says it failed
	gone        bool   // of an attempt: its return says there is no such file
	opener      string // of an attempt: what runs itself again from memory (tracefilter.OpenedBy)
	own         bool   // of an attempt: that is a container runtime of the host

	again  bool                    // set by the decision: of a start too soon after another to learn
	report *domain.BehaviourReport // set by the decision: what reports the event
	raise  bool                    // set by the decision: stored as high
	rules  []string                // set by the decision: the check rules that hold
}

// judgeBehaviour compares what the services of the host did in this batch with the checks and their lists.
// It stores what is reported as high, counts the hits of the check rules and writes the incidents; a batch
// that is resent is judged again and adds nothing to them. An error means the batch is not judged.
func (s *HostTelemetryIngest) judgeBehaviour(ctx context.Context, agentID string, rules *traceRuleSet, p *HostTelemetryPayload, b *traceBatch, resent bool) error {
	if s.Behaviour == nil || rules.hostID == "" || len(b.judged) == 0 {
		return nil
	}
	if rules.err != nil { // the lists are not taught with the checks off
		s.behaviourFailed(rules.hostID, rules.err)
		return rules.err
	}
	s.behaviour.open()
	checks := behaviourChecks(rules.rules)
	now := time.Now()
	events := s.behaviourEvents(agentID, rules.hostID, p, b.judged, checks, now)
	if len(events) == 0 {
		return nil
	}
	q := domain.BehaviourQuery{ProjectID: rules.projectID, HostID: rules.hostID, AgentID: agentID}
	for _, ev := range events {
		if !slices.Contains(q.Services, ev.service) {
			q.Services = append(q.Services, ev.service)
		}
		for _, key := range []tracefilter.ListKey{ev.key, ev.earlier} {
			if key.Service != "" && !slices.Contains(q.Keys, key) {
				q.Keys = append(q.Keys, key)
			}
		}
	}
	var state *domain.BehaviourState
	err := s.Behaviour.Behaviour(ctx, q, func(st *domain.BehaviourState) []*domain.BehaviourReport {
		state = st
		reports := decideBehaviour(st, events, checks, now)
		if resent {
			return nil
		}
		return reports
	})
	if err != nil {
		s.behaviourFailed(rules.hostID, err)
		if errors.Is(err, domain.ErrBehaviourRefused) {
			return nil // it would fail the same way every time
		}
		return err
	}
	s.rememberBehaviour(agentID, rules.hostID, events, state, now)
	for _, ev := range events {
		for _, id := range ev.rules {
			b.detectionHits[id]++
		}
		switch {
		case !ev.raise || ev.t.Severity >= behaviourSeverity && ev.row >= 0:
		case ev.row >= 0:
			b.rows[ev.row].Severity, b.rows[ev.row].SeverityName = behaviourSeverity, "high"
		default: // the noise filter had dropped it
			ev.t.Severity, ev.t.SeverityName = max(ev.t.Severity, behaviourSeverity), "high"
			ts, _ := time.Parse(time.RFC3339Nano, ev.t.Timestamp)
			b.rows = appendTraceRow(b.rows, ev.t, storedTime(ts, now))
			b.ruleIDs = append(b.ruleIDs, "")
		}
	}
	return nil
}

// behaviourFailed logs one line a minute at most: a failure that stays meets every batch.
func (s *HostTelemetryIngest) behaviourFailed(hostID string, err error) {
	last, now := s.behaviour.logged.Load(), time.Now().UnixNano()
	if now-last >= int64(time.Minute) && s.behaviour.logged.CompareAndSwap(last, now) {
		log.Printf("[ingest] behaviour of host %s: %v", hostID, err)
	}
}

// behaviourChecks are the checks the built-in rules of a host turn on, with the rule of each.
func behaviourChecks(rules []domain.DetectionRule) map[string]string {
	checks := map[string]string{}
	for _, r := range rules {
		if check, ok := r.BehaviourCheck(); ok && r.BuiltIn && r.Enabled {
			checks[check] = r.ID
		}
	}
	return checks
}

// holdingChecks are the rules of the checks that hold for t in a service of that kind.
func holdingChecks(checks map[string]string, t *TraceEventPayload, kind tracefilter.ServiceKind) []string {
	if len(checks) == 0 {
		return nil
	}
	var rules []string
	for _, check := range tracefilter.HoldingChecks(t, kind) {
		if id, on := checks[check]; on {
			rules = append(rules, id)
		}
	}
	return rules
}

// behaviourEvents are the events of the batch the store has to see, with each return joined to the attempt
// of its exec.
func (s *HostTelemetryIngest) behaviourEvents(agentID, hostID string, p *HostTelemetryPayload, judged []judgedEvent, checks map[string]string, now time.Time) []*behaviourEvent {
	var events []*behaviourEvent
	open := map[string]*behaviourEvent{} // by process, its last attempt while the return has not come
	threads := map[string][]int{}        // by process, its threads with such an attempt
	for i, j := range judged {
		t := &p.TraceEvents[j.event]
		service, ok := tracefilter.ServiceOf(t)
		if !ok || t.EventName == "rename" && noSuchFile(t.RetVal) {
			continue
		}
		if t.EventName == "execve" && tracefilter.StartsOpenFile(t) {
			if back := returnOf(t, p, judged[i+1:]); back != nil {
				tracefilter.NameOpenFile(t, back)
			}
		}
		ev := &behaviourEvent{t: t, row: j.row, service: service, kind: tracefilter.ServiceKindOf(t)}
		ev.opener, ev.own = tracefilter.OpenedBy(t)
		key, listable := behaviourKey(service, t)
		ev.key, ev.listed = key, listable && learns(t)
		switch t.EventName {
		case "execve", "execveat", "exec_exit":
			ev.process = agentID + "\x00" + strconv.Itoa(t.PID) + "\x00" + t.ProcessStartNS
		}
		switch t.EventName {
		case "execve", "execveat":
			if _, ok := threads[ev.process]; !ok {
				s.behaviour.waiting.Get(ev.process, func(a *behaviourAttempt) {
					if !a.ran {
						threads[ev.process] = a.threads
					}
				})
			}
			s.behaviour.waiting.Delete(ev.process)
			delete(open, ev.process)
			threads[ev.process] = withoutThread(threads[ev.process], t.TID)
			if t.EventName == "execve" { // the other has no return
				threads[ev.process] = append(threads[ev.process], t.TID)
				open[ev.process] = ev
			}
		case "exec_exit":
			// A failed exec is its thread's; one that ran has the id of the process.
			// The one that ran of several threads' can be any, so it is judged by what its return says.
			own, a, tids := false, open[ev.process], threads[ev.process]
			if t.RetVal >= 0 {
				delete(threads, ev.process)
			} else if tids != nil {
				threads[ev.process] = withoutThread(tids, t.TID)
			}
			switch {
			case a != nil && (t.RetVal >= 0 || a.t.TID == t.TID):
				delete(open, ev.process)
				if t.RetVal >= 0 && len(tids) > 1 {
					break
				}
				ev.attempt, ev.earlier, own, a.answered = a, a.key, a.own, true
				a.failed, a.gone, a.ran = t.RetVal < 0, noSuchFile(t.RetVal), tracefilter.RanFile(a.t, t)
				tracefilter.NameOpener(t, a.opener)
			case tids == nil:
				s.behaviour.waiting.Get(ev.process, func(a *behaviourAttempt) {
					if t.RetVal < 0 {
						a.threads = withoutThread(a.threads, t.TID)
					}
					// An attempt has one return, which a refused batch brings again. A later one is of an exec
					// whose attempt the agent did not send.
					id := cmp.Or(t.EventID, t.Timestamp)
					id = id[:min(len(id), refusedEventIDMax)]
					if t.RetVal < 0 && a.tid != t.TID || a.answer != "" && a.answer != id {
						a.ran = a.ran || t.RetVal >= 0
						return
					}
					a.answer, a.ran = id, t.RetVal >= 0
					if t.RetVal < 0 || len(a.threads) < 2 {
						ev.earlier, ev.toldEarlier, own = a.key, a.reported, a.own
						tracefilter.NameOpener(t, a.opener)
					}
				})
			}
			key, listable = behaviourKey(service, t) // by the opener
			ev.key, ev.listed = key, listable && learns(t)
			// What the attempt was taken for says nothing of another file.
			if ev.earlier != ev.key && tracefilter.StartsOpenFile(t) {
				ev.earlier = tracefilter.ListKey{}
			}
			if own {
				ev.key, ev.listed = tracefilter.ListKey{}, false
			}
		}
		if s.behaviourNeeded(hostID, ev, checks, now) {
			events = append(events, ev)
		}
	}
	for process, tids := range threads {
		if len(tids) == 0 {
			continue
		}
		w := behaviourAttempt{answer: "none", threads: tids}
		if a := open[process]; a != nil {
			w = behaviourAttempt{key: a.key, tid: a.t.TID, opener: a.opener, own: a.own, threads: tids}
		}
		s.behaviour.waiting.Update(process, func(a *behaviourAttempt, _ bool) { *a = w })
	}
	// A search along PATH asks for files that are not there: nothing ran.
	return slices.DeleteFunc(events, func(ev *behaviourEvent) bool { return ev.gone })
}

// withoutThread is a copy of tids without tid. Of many it keeps the last few and a number that is no
// thread's: with more than it knows, a return can always be of several.
func withoutThread(tids []int, tid int) []int {
	const most = 8
	kept := make([]int, 0, len(tids)+1)
	for _, other := range tids {
		if other != tid {
			kept = append(kept, other)
		}
	}
	if len(kept) > most {
		kept = kept[len(kept)-most:]
		kept[0] = -1
	}
	return kept
}

// returnOf is the successful return of the exec t in the events after it, nil without one and when the
// process tries another exec before, as of two threads either can have run.
func returnOf(t *TraceEventPayload, p *HostTelemetryPayload, after []judgedEvent) *TraceEventPayload {
	for _, j := range after {
		next := &p.TraceEvents[j.event]
		if next.PID != t.PID || next.ProcessStartNS != t.ProcessStartNS {
			continue
		}
		switch next.EventName {
		case "exec_exit":
			if next.RetVal == 0 {
				return next
			}
			return nil
		case "execve", "execveat":
			return nil
		}
	}
	return nil
}

func noSuchFile(ret int) bool { return ret == -linuxENOENT || ret == -linuxENOTDIR }

// behaviourKey is the entry a report of t goes to, and whether the list can hold it. A check can report a
// connection to no address (0.0.0.0), which keeps what was sent.
func behaviourKey(service string, t *TraceEventPayload) (tracefilter.ListKey, bool) {
	if key, ok := tracefilter.ListEntry(t); ok {
		return key, true
	}
	if t.EventName == "connect" {
		address := tracefilter.CleanText(net.JoinHostPort(t.Addr, strconv.Itoa(t.Port)), 128)
		return tracefilter.ListKey{Service: service, Question: tracefilter.QuestionConnect, Target: address}, false
	}
	return tracefilter.ListKey{}, false
}

// learns reports an event the list is filled from: the return of a successful exec, which names the file
// that runs, an execveat (it has no return), and writes and connections.
func learns(t *TraceEventPayload) bool {
	switch t.EventName {
	case "execve":
		return false
	case "exec_exit":
		return t.RetVal == 0
	}
	return true
}

// behaviourNeeded reports an event that can change a list or open an incident.
func (s *HostTelemetryIngest) behaviourNeeded(hostID string, ev *behaviourEvent, checks map[string]string, now time.Time) bool {
	var service, entry behaviourKnown
	if !s.behaviour.known.Get(hostID+"\x00"+ev.service, func(k *behaviourKnown) { service = *k }) ||
		now.Sub(service.at) >= behaviourKnownFor || ev.kind&^service.kind != 0 {
		return true
	}
	// The store keeps when the service started, and follows a run of starts while it learns from them.
	if at := behaviourTime(ev.t, now); ev.t.UnitFresh && (at.Sub(service.fresh) > behaviourSameStart ||
		at.After(service.graced) && at.Sub(service.began) <= behaviourGraceMost) {
		return true
	}
	// A return is silent when the entry of its attempt is accepted.
	if ev.earlier.Service != "" && ev.earlier != ev.key {
		var attempt behaviourKnown
		if s.behaviour.known.Get(entryCacheKey(hostID, ev.earlier), func(k *behaviourKnown) { attempt = *k }) &&
			attempt.accepted && now.Sub(attempt.at) < behaviourAcceptedFor {
			return false
		}
	}
	seen := ev.key.Service != "" && s.behaviour.known.Get(entryCacheKey(hostID, ev.key), func(k *behaviourKnown) { entry = *k })
	if seen && entry.accepted && now.Sub(entry.at) < behaviourAcceptedFor {
		return false
	}
	if ev.key.Service != "" && len(holdingChecks(checks, ev.t, service.kind)) > 0 {
		return true
	}
	return ev.listed && !service.unlisted && (!seen || entry.accepted || !sameDay(entry.at, now))
}

func entryCacheKey(hostID string, k tracefilter.ListKey) string {
	return hostID + "\x00" + k.Service + "\x00" + string(k.Question) + "\x00" + k.Target
}

func sameDay(a, b time.Time) bool {
	return a.UTC().Format(time.DateOnly) == b.UTC().Format(time.DateOnly)
}

// rememberBehaviour keeps what the store now holds: the services, the entries that report nothing, and
// which attempts that still wait for their return are reported.
func (s *HostTelemetryIngest) rememberBehaviour(agentID, hostID string, events []*behaviourEvent, st *domain.BehaviourState, now time.Time) {
	for name, svc := range st.Services {
		s.behaviour.known.Update(hostID+"\x00"+name, func(k *behaviourKnown, _ bool) {
			*k = behaviourKnown{at: now, kind: svc.Kind, unlisted: svc.Unlisted, fresh: svc.LastFreshAt, began: svc.GraceBegan, graced: svc.GracedAt}
		})
	}
	for _, ev := range events {
		e, accepted := st.Entries[ev.key], st.Accepted[ev.key]
		// A connection that a full list cannot hold reports nothing either.
		silent := e == nil && ev.key.Question == tracefilter.QuestionConnect ||
			e != nil && (e.State == tracefilter.EntryLearned || e.State == tracefilter.EntryPleaseCheck)
		if accepted || ev.listed && silent {
			s.behaviour.known.Update(entryCacheKey(hostID, ev.key), func(k *behaviourKnown, _ bool) {
				*k = behaviourKnown{at: now, accepted: accepted}
			})
		}
		if ev.t.EventName == "execve" && ev.report != nil && !ev.answered {
			s.behaviour.waiting.Get(ev.process, func(w *behaviourAttempt) {
				w.reported = w.reported || w.key == ev.key && w.tid == ev.t.TID
			})
		}
	}
}

// behaviourDecision applies the events of one batch to what the lists hold.
type behaviourDecision struct {
	st      *domain.BehaviourState
	now     time.Time
	byKey   map[tracefilter.ListKey]*domain.BehaviourReport
	groups  map[string]*domain.BehaviourReport // by service
	named   map[*domain.BehaviourReport][]string
	reports []*domain.BehaviourReport
}

// decideBehaviour changes st by the events and returns the incidents to open or add to; none while the
// project only records.
func decideBehaviour(st *domain.BehaviourState, events []*behaviourEvent, checks map[string]string, now time.Time) []*domain.BehaviourReport {
	d := &behaviourDecision{st: st, now: now,
		byKey: map[tracefilter.ListKey]*domain.BehaviourReport{}, groups: map[string]*domain.BehaviourReport{},
		named: map[*domain.BehaviourReport][]string{}}
	// The kinds first: a check may need one that a later event of the batch shows.
	for _, ev := range events {
		ev.report, ev.raise, ev.rules, ev.again = nil, false, nil, false // the store may ask twice
		svc := st.Services[ev.service]
		if svc == nil {
			svc = &domain.BehaviourService{WatchedSince: now, Changed: true}
			st.Services[ev.service] = svc
		}
		if ev.kind&^svc.Kind != 0 {
			svc.Kind, svc.Changed = svc.Kind|ev.kind, true
		}
		if !sameDay(svc.SeenAt, now) {
			svc.SeenAt, svc.Changed = now, true
		}
		if ev.t.UnitFresh {
			// The systemd of a login from before the agent shows nothing of what one starts, and the next
			// login can be weeks later: the first start of one that is seen begins the week.
			if svc.LastFreshAt.IsZero() && strings.HasPrefix(ev.service, "user@") {
				svc.WatchedSince, svc.Changed = now, true
			}
			ev.again = !freshStart(svc, behaviourTime(ev.t, now))
		}
	}
	for _, ev := range events {
		d.judge(ev, checks)
	}
	if !st.Alerts {
		return nil
	}
	return d.reports
}

func (d *behaviourDecision) judge(ev *behaviourEvent, checks map[string]string) {
	if ev.key.Service == "" {
		return
	}
	svc := d.st.Services[ev.service]
	ev.rules = holdingChecks(checks, ev.t, svc.Kind)
	checked := len(ev.rules) > 0

	// One exec is one report and one entry, those of its attempt. The return can name it otherwise: a
	// script in a temporary folder is that to the attempt and its interpreter to the return, and accepting
	// the one must not accept the other. A check reports a return whose attempt nothing reported or accepted.
	told := ev.toldEarlier || ev.attempt != nil && ev.attempt.report != nil
	listedByAttempt := ev.earlier.Service != "" && ev.earlier != ev.key && (d.st.Accepted[ev.earlier] || d.st.Entries[ev.earlier] != nil)
	if told || listedByAttempt && (!checked || d.st.Accepted[ev.earlier]) {
		if d.st.Accepted[ev.earlier] {
			ev.rules = nil
		}
		ev.raise = told && d.st.Alerts
		return
	}

	e, isNew := d.st.Entries[ev.key], false
	var state tracefilter.EntryState
	switch {
	case e != nil:
		state = e.State
		if !sameDay(e.LastSeen, d.now) {
			e.LastSeen, e.Changed = d.now, true
		}
	case !ev.listed && !checked:
		return
	default:
		t := ev.t
		if ev.again {
			stale := *t
			stale.UnitFresh, t = false, &stale
		}
		state = tracefilter.EntryStateAt("", t, svc.Kind, checked, svc.WatchedSince, d.now)
		if state == "" {
			state = tracefilter.EntryNew
		}
		e = d.add(ev.key, svc, state, checked)
		isNew = e != nil
	}
	if d.st.Accepted[ev.key] {
		ev.rules = nil
		return
	}
	if !checked && !(ev.listed && !svc.Unlisted && state.Alarms()) {
		return
	}
	if e != nil {
		e.Reported, e.Changed = true, true
	}
	ev.raise = d.st.Alerts
	d.report(ev, e, svc, isNew, checked)
}

// freshStart records the start seen at at and reports whether it learns its new harmless programs. A
// service that also started within the week before does not: a timer has a new unit at every run, so
// nothing it starts would ever be new. Starts that follow one that does, each within a minute of the one
// before and ten minutes in all, are the same coming up.
func freshStart(svc *domain.BehaviourService, at time.Time) bool {
	follows := !svc.GraceBegan.IsZero() && !at.Before(svc.GraceBegan.Add(-behaviourSameStart)) &&
		!at.After(svc.GracedAt.Add(behaviourSameStart)) && at.Sub(svc.GraceBegan) <= behaviourGraceMost
	graced := follows || svc.LastFreshAt.IsZero() || at.Sub(svc.LastFreshAt) >= tracefilter.LearningPeriod
	if graced && !follows {
		svc.GraceBegan, svc.GracedAt, svc.Changed = at, at, true
	}
	if follows && at.After(svc.GracedAt) {
		svc.GracedAt, svc.Changed = at, true
	}
	if at.After(svc.LastFreshAt) && (graced || at.Sub(svc.LastFreshAt) > behaviourSameStart) {
		svc.LastFreshAt, svc.Changed = at, true
	}
	return graced
}

// add puts a new entry in the list of its service; nil when the list or the host's lists are full. A
// service that fills its list while it is learned gets none: all it did later would look new. After that
// week a full list reports each new thing and stores none. Connections have a list of their own, which
// hides nothing when it is full: they are never new.
func (d *behaviourDecision) add(key tracefilter.ListKey, svc *domain.BehaviourService, state tracefilter.EntryState, checked bool) *domain.BehaviourEntry {
	used, hostUsed := &svc.Entries, &d.st.HostEntries
	connect := key.Question == tracefilter.QuestionConnect
	if connect {
		used, hostUsed = &svc.Connections, &d.st.HostConnections
	}
	extra := 0
	if checked {
		extra = behaviourCheckedExtra
	}
	if *used >= behaviourServiceEntries+extra || *hostUsed >= behaviourHostEntries+extra {
		if !connect && !svc.Unlisted && d.now.Sub(svc.WatchedSince) < tracefilter.LearningPeriod {
			svc.Unlisted, svc.Changed = true, true
		}
		return nil
	}
	e := &domain.BehaviourEntry{State: state, LastSeen: d.now, Changed: true}
	d.st.Entries[key] = e
	*used++
	*hostUsed++
	return e
}

// report puts the event in an incident: the one that reports its entry already, else one of its own, or
// for a new harmless start that no check reports, the group of its service.
func (d *behaviourDecision) report(ev *behaviourEvent, e *domain.BehaviourEntry, svc *domain.BehaviourService, isNew, checked bool) {
	if r := d.byKey[ev.key]; r != nil {
		r.Count++
		ev.report = r
		return
	}
	technique, tactic := behaviourMITRE(ev.key.Question)
	r := &domain.BehaviourReport{Kind: domain.BehaviourOne, Service: ev.service, Technique: technique, Tactic: tactic, Target: ev.key.Target}
	fresh := true
	switch {
	case e != nil && e.Incident == "" && !checked && harmlessStart(ev.t, d.now):
		if group := d.groups[ev.service]; group != nil {
			r, fresh = group, false
		} else {
			r.Kind, d.groups[ev.service] = domain.BehaviourGroup, r
			if open := d.st.Groups[ev.service]; open != nil {
				r.Incident, d.named[r] = open.Incident, slices.Clone(open.Targets)
			}
		}
		d.named[r] = append(d.named[r], ev.key.Target)
		r.Text = behaviourText(ev, d.named[r], svc.WatchedSince, isNew, d.now)
	default:
		r.Text = behaviourText(ev, []string{ev.key.Target}, svc.WatchedSince, isNew, d.now)
		switch {
		case e == nil:
			r.Kind = domain.BehaviourOverflow
			r.Text += " Its list is full."
		case e.Incident != "":
			r.Incident, r.Repeat = e.Incident, true
		}
	}
	if fresh {
		d.reports = append(d.reports, r)
	}
	r.Count++
	if e != nil {
		r.Entries = append(r.Entries, ev.key)
	}
	d.byKey[ev.key], ev.report = r, r
}

// harmlessStart is a start with nothing the checks look for, by the rule that makes such a start learned
// in a service that is coming up.
func harmlessStart(t *TraceEventPayload, now time.Time) bool {
	fresh := *t
	fresh.UnitFresh = true
	key, ok := tracefilter.ListEntry(&fresh)
	return ok && key.Question == tracefilter.QuestionStart &&
		tracefilter.EntryStateAt("", &fresh, 0, false, now.Add(-2*tracefilter.LearningPeriod), now) == tracefilter.EntryLearned
}

// behaviourTime is when t happened by the agent's clock, never later than now.
func behaviourTime(t *TraceEventPayload, now time.Time) time.Time {
	ts, _ := time.Parse(time.RFC3339Nano, t.Timestamp)
	if ts = storedTime(ts, now); ts.After(now) {
		return now
	}
	return ts
}

func behaviourMITRE(q tracefilter.Question) (technique, tactic string) {
	switch q {
	case tracefilter.QuestionStart:
		return mitreForEvent("execve")
	case tracefilter.QuestionConnect:
		return mitreForEvent("connect")
	}
	return "T1543", "Persistence"
}

// behaviourText is what the incident says: what the service did, and for how long it has been watched.
func behaviourText(ev *behaviourEvent, targets []string, watchedSince time.Time, isNew bool, now time.Time) string {
	var text string
	t := ev.t
	failed := ev.failed || t.RetVal < 0 && !(t.EventName == "connect" && t.RetVal == -linuxEINPROGRESS)
	did := func(done, tried string) string {
		if failed {
			return " tried to " + tried + " "
		}
		return " " + done + " "
	}
	switch {
	case len(targets) > 1:
		named := targets[:min(len(targets), behaviourNamed)]
		text = ev.service + " started " + strconv.Itoa(len(targets)) + " programs it had not started before: " + strings.Join(named, ", ")
		if more := len(targets) - len(named); more > 0 {
			text += " and " + strconv.Itoa(more) + " more"
		}
		text += "."
	case ev.key.Question == tracefilter.QuestionWrite:
		text = ev.service + did("wrote", "write") + ev.key.Target + "."
	case ev.key.Question == tracefilter.QuestionConnect:
		address := net.JoinHostPort(t.Addr, strconv.Itoa(t.Port))
		text = ev.service + ": " + tracefilter.CleanText(t.Comm, 64) + did("opened", "open") + "a connection to " + tracefilter.CleanText(address, 128) + "."
	default:
		thing := ev.key.Target
		switch {
		case thing == "temporary file" || thing == "file in memory":
			if thing == "temporary file" {
				thing = "a file from a temporary folder"
			} else {
				thing = "a file in memory"
			}
			// The path only: arguments can hold passwords.
			if file := tracefilter.StartFile(t); file != "" {
				thing += " (" + tracefilter.CleanText(file, 200) + ")"
			}
		case strings.HasPrefix(thing, "bare "):
			thing = strings.TrimPrefix(thing, "bare ") + " without a command"
		}
		text = ev.service + did("started", "start") + thing + "."
		if ev.ran != "" {
			text += " The program that ran is " + tracefilter.CleanText(ev.ran, 200) + "."
		}
	}
	if days := int(now.Sub(watchedSince) / (24 * time.Hour)); days >= 1 {
		span := strconv.Itoa(days) + " days."
		if days == 1 {
			span = "1 day."
		}
		if isNew && len(targets) == 1 {
			text += " First seen today, the service has been watched for " + span
		} else {
			text += " The service has been watched for " + span
		}
	}
	// Only the control plane names a chain; the text holds names a program chose.
	return strings.ReplaceAll(text, domain.CorrelationMark, " [correlation ")
}
