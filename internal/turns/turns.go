// Package turns shares a bounded resource between organisations: whoever has
// to wait is served in turn, one organisation after the other.
package turns

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Queue hands out a fixed number of places. Those who wait are served one
// organisation after the other, so that the requests of one do not keep
// the others waiting.
type Queue struct {
	mu      sync.Mutex
	free    int
	order   []string // organisations with somebody waiting
	waiting map[string][]chan struct{}
}

// New returns a queue in front of n places.
func New(n int) *Queue {
	return &Queue{free: n, waiting: map[string][]chan struct{}{}}
}

// Take waits for a place and returns what gives it back; nil when the wait
// was too long or the caller has gone.
func (t *Queue) Take(ctx context.Context, org string, wait time.Duration) func() {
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
func (t *Queue) drop(org string, i int) {
	t.waiting[org] = slices.Delete(t.waiting[org], i, i+1)
	if len(t.waiting[org]) == 0 {
		delete(t.waiting, org)
		t.order = slices.DeleteFunc(t.order, func(o string) bool { return o == org })
	}
}

func (t *Queue) give() {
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
