package agentserver

import (
	"cmp"
	"sync"
	"time"
)

// defaultTracePushPerProject bounds the trace-policy pushes of one project that
// load rows and send at the same time.
const defaultTracePushPerProject = 4

// A push whose rows could not be read is tried again, this many times this far
// apart: nothing else sends the change to an agent that stays connected.
const tracePushRetries, defaultTracePushRetryDelay = 5, 2 * time.Second

// tracePushScheduler serialises and coalesces trace-policy pushes per agent
// and bounds them per project. There is no process-wide lock: one project's
// multi-host apply (up to 1,000 agents) waits only on its own project's
// slots, never in front of another tenant's push.
type tracePushScheduler struct {
	mu       sync.Mutex
	agents   map[string]*tracePushAgent           // agent id → push in progress
	projects map[string]*tracePushProject         // project id → slots (refcounted)
	pushFn   func(agentID, projectID string) bool // tests only; nil = pushTracePoliciesOnce
}

type tracePushAgent struct {
	pending bool // another push was requested while this one ran
}

type tracePushProject struct {
	slots chan struct{}
	refs  int
}

// nextTracePushGeneration returns a strictly increasing generation based on
// the wall clock, safe for concurrent pushes.
func (s *Server) nextTracePushGeneration() int64 {
	for {
		prev := s.tracePushGeneration.Load()
		next := time.Now().UnixNano()
		if next <= prev {
			next = prev + 1
		}
		if s.tracePushGeneration.CompareAndSwap(prev, next) {
			return next
		}
	}
}

// scheduleTracePush pushes the agent's policies unless a push for the agent
// is already in progress; then it marks the agent pending and returns, and
// the caller in progress pushes once more after its current push (rows are
// read afresh, so the last change is always delivered). Pushes of one agent
// never overlap, so the agent receives snapshots in the order they were read.
func (s *Server) scheduleTracePush(agentID, projectID string) {
	t := &s.tracePush
	t.mu.Lock()
	if t.agents == nil {
		t.agents = map[string]*tracePushAgent{}
		t.projects = map[string]*tracePushProject{}
	}
	if a, ok := t.agents[agentID]; ok {
		a.pending = true
		t.mu.Unlock()
		return
	}
	a := &tracePushAgent{}
	t.agents[agentID] = a
	p := t.projects[projectID]
	if p == nil {
		p = &tracePushProject{slots: make(chan struct{}, cmp.Or(s.tracePushPerProject, defaultTracePushPerProject))}
		t.projects[projectID] = p
	}
	p.refs++
	t.mu.Unlock()

	push := s.pushTracePoliciesOnce
	if t.pushFn != nil {
		push = t.pushFn
	}
	for failed := 0; ; {
		p.slots <- struct{}{}
		loaded := push(agentID, projectID)
		<-p.slots
		if !loaded && failed < tracePushRetries {
			failed++
			time.Sleep(cmp.Or(s.tracePushRetryDelay, defaultTracePushRetryDelay))
			continue
		}
		failed = 0
		t.mu.Lock()
		if a.pending {
			a.pending = false
			t.mu.Unlock()
			continue
		}
		// Done: leave under the same lock that a new request checks, so a
		// request either sees this push (and is coalesced into it) or
		// starts its own.
		delete(t.agents, agentID)
		p.refs--
		if p.refs == 0 {
			delete(t.projects, projectID)
		}
		t.mu.Unlock()
		return
	}
}
