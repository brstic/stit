package control

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"
)

// calculations are the requests that keep a processor busy: compiling a
// policy, replaying traffic against it, computing exposure, checking the
// chain of the trail. A revocation changes hands several times on its way
// (network, database, signature) and would wait behind all of them each
// time; so only some run at once and a part of the machine stays free.
var calculations = map[string]bool{
	"POST /v1/policies/validate":           true,
	"POST /v1/policies":                    true,
	"POST /v1/policies/{number}/approvals": true,
	"POST /v1/simulations":                 true,
	"POST /v1/releases":                    true,
	"PUT /v1/management":                   true,
	"GET /v1/overview":                     true,
	"GET /v1/services":                     true,
	"GET /v1/exposure/{service}":           true,
	"GET /v1/audit/verify":                 true,
}

// calcWait is how long a calculation waits for its turn before it is
// refused with 503 busy.
const calcWait = 20 * time.Second

// turns hands out a fixed number of places. Those who wait are served one
// organisation after the other, so that the requests of one do not keep
// the others waiting.
type turns struct {
	mu      sync.Mutex
	free    int
	order   []string // organisations with somebody waiting
	waiting map[string][]chan struct{}
}

// newTurns leaves a quarter of the processors, one at least, to the rest.
func newTurns(processors int) *turns {
	return &turns{free: max(1, processors-max(1, processors/4)), waiting: map[string][]chan struct{}{}}
}

// take waits for a place and returns what gives it back; nil when the wait
// was too long or the caller has gone.
func (t *turns) take(ctx context.Context, org string, wait time.Duration) func() {
	t.mu.Lock()
	if t.free > 0 {
		t.free--
		t.mu.Unlock()
		return t.give
	}
	mine := make(chan struct{})
	if len(t.waiting[org]) == 0 {
		t.order = append(t.order, org)
	}
	t.waiting[org] = append(t.waiting[org], mine)
	t.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-mine:
		return t.give
	case <-timer.C:
	case <-ctx.Done():
	}
	t.mu.Lock()
	i := slices.Index(t.waiting[org], mine)
	if i >= 0 {
		t.drop(org, i)
	}
	t.mu.Unlock()
	if i < 0 {
		t.give() // the place came at the last moment
	}
	return nil
}

// drop removes one who waits; the caller holds the lock.
func (t *turns) drop(org string, i int) {
	t.waiting[org] = slices.Delete(t.waiting[org], i, i+1)
	if len(t.waiting[org]) == 0 {
		delete(t.waiting, org)
		t.order = slices.DeleteFunc(t.order, func(o string) bool { return o == org })
	}
}

func (t *turns) give() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.order) == 0 {
		t.free++
		return
	}
	org := t.order[0]
	next := t.waiting[org][0]
	t.order = append(t.order[1:], org)
	t.drop(org, 0)
	close(next)
}

// inTurn runs a calculation when its turn comes.
func (s *Server) inTurn(h handler) handler {
	return func(c *reqCtx) (*response, error) {
		done := s.calc.take(c.r.Context(), c.p.Tenant, calcWait)
		if done == nil {
			e := fail(http.StatusServiceUnavailable, "busy", "the control plane is busy with other calculations; try again")
			e.Retry = 5 * time.Second
			return nil, e
		}
		defer done()
		return h(c)
	}
}
