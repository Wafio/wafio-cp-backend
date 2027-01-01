package agentserver

import (
	"cmp"
	"math/rand/v2"
	"sync"
	"time"
)

// defaultTracePushPerProject bounds the trace-policy pushes of one project that
// load rows and send at the same time.
const defaultTracePushPerProject = 4

// A push that could not read what to send is tried again for as long as the agent is connected:
// nothing else sends the change to an agent that stays. The pause doubles from the default up to
// the maximum.
const defaultTracePushRetryDelay, maxTracePushRetryDelay = 2 * time.Second, time.Minute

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
	pending bool          // another push was requested while this one ran
	wake    chan struct{} // ends the pause before a retry
}

func (a *tracePushAgent) wakeUp() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// wakeTracePush has a push of the agent that pauses before a retry look again now.
func (s *Server) wakeTracePush(agentID string) {
	s.tracePush.mu.Lock()
	defer s.tracePush.mu.Unlock()
	if a := s.tracePush.agents[agentID]; a != nil {
		a.wakeUp()
	}
}

// tracePushRetryPause is the pause after that many failures in a row. Its second half is random,
// so that agents that failed together do not all read again together.
func tracePushRetryPause(first time.Duration, failed int) time.Duration {
	pause := min(first<<min(failed-1, 5), maxTracePushRetryDelay)
	return pause/2 + rand.N(pause/2+1)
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
	push := s.pushTracePoliciesOnce
	if s.tracePush.pushFn != nil {
		push = s.tracePush.pushFn
	}
	s.schedulePush(&s.tracePush, agentID, projectID, func() bool { return push(agentID, projectID) },
		func() bool { return len(s.hostStreams(agentID, projectID)) > 0 })
}

// schedulePush runs push under the rules of scheduleTracePush for what t keeps under key. A push that
// could not read what to send is tried again while connected says that somebody waits for it.
func (s *Server) schedulePush(t *tracePushScheduler, key, projectID string, push, connected func() bool) {
	t.mu.Lock()
	if t.agents == nil {
		t.agents = map[string]*tracePushAgent{}
		t.projects = map[string]*tracePushProject{}
	}
	if a, ok := t.agents[key]; ok {
		a.pending = true
		a.wakeUp()
		t.mu.Unlock()
		return
	}
	a := &tracePushAgent{wake: make(chan struct{}, 1)}
	t.agents[key] = a
	p := t.projects[projectID]
	if p == nil {
		p = &tracePushProject{slots: make(chan struct{}, cmp.Or(s.tracePushPerProject, defaultTracePushPerProject))}
		t.projects[projectID] = p
	}
	p.refs++
	t.mu.Unlock()

	for failed := 0; ; {
		p.slots <- struct{}{}
		loaded := push()
		<-p.slots
		if !loaded {
			failed++
			select {
			case <-a.wake: // a newer push, or a stream of the agent ended
			case <-time.After(tracePushRetryPause(cmp.Or(s.tracePushRetryDelay, defaultTracePushRetryDelay), failed)):
			}
			// An agent that left is sent the set when it connects again.
			if connected() {
				continue
			}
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
		delete(t.agents, key)
		p.refs--
		if p.refs == 0 {
			delete(t.projects, projectID)
		}
		t.mu.Unlock()
		return
	}
}
