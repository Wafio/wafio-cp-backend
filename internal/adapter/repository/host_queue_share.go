package repository

import (
	"sync"

	"github.com/wafio/wafio-cp-backend/internal/fairshare"
)

// hostQueueRows is the size of each write queue: three times what one agent can hold of it (queueShare).
const hostQueueRows = 3 * 4096

// queueShare bounds what one tenant holds of a queue all tenants write through, so that a flood leaves
// room for the others. The zero value is ready to use.
type queueShare struct {
	mu   sync.Mutex
	held fairshare.Tiered // accounts, and their agents
}

// take charges n rows to an agent of owner if afterwards the account holds no more than the queue has
// free, and the agent no more than half of that.
func (q *queueShare) take(owner, agentID string, n, free int) bool {
	if n == 0 {
		return true // nothing to queue, whatever the tenant already holds
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	owner, free = q.held.OwnerOf(owner, agentID), free-n
	if q.held.OwnerCount(owner)+n > free || 2*(q.held.Count(agentID)+n) > free {
		return false
	}
	q.held.Add(owner, agentID, n)
	return true
}

// total is the rows held of the queue.
func (q *queueShare) total() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.held.Total()
}

// release returns a row the agent held once its writer is done with it.
func (q *queueShare) release(agentID string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.held.Add("", agentID, -1)
}

// ownerOfAgent is the account the agent's queued rows are charged to.
func (s *HostEventStore) ownerOfAgent(agentID string) string {
	if s.ownerOf == nil {
		return ""
	}
	owner := s.ownerOf(agentID)
	s.owners.Store(agentID, owner)
	return owner
}
