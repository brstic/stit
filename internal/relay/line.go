package relay

import (
	"container/heap"
	"context"
	"io"
	"sync"
	"time"
)

// Division of bandwidth. The relay cannot see how fast its network is; when
// it is told (Capacity), what passes through takes turns: organisations by
// their weights, and within one its people equally, however many flows each
// has open. Whoever wants less than a share gets all of it without waiting,
// and what is left over goes to those who want more.
//
// This is start-time fair queueing on two levels. Every byte enters and
// leaves the relay once, whichever way it goes, so there is one line for both
// directions.

// chunk is the most that passes in one turn. A small one keeps the wait of
// the others short.
const chunk = 16 << 10

// catchUp is how much of an unused moment may be made up for, so that late
// timers do not cost bandwidth.
const catchUp = 5 * time.Millisecond

type line struct {
	rate float64 // bytes per second

	mu    sync.Mutex
	next  time.Time // when the line is free again
	timer *time.Timer
	armed bool
	orgs  map[string]*lane
	ready lanes
	clock float64
	waits int64
}

// lane is an organisation, or a person within one.
type lane struct {
	weight  float64
	members int
	// at is the position on its parent's clock of what it sends next.
	at     float64
	queued bool
	// An organisation has people, a person has turns.
	people map[string]*lane
	ready  lanes
	clock  float64
	turns  []*turn
}

type turn struct {
	bytes int
	ready chan struct{}
	gone  bool
}

// lanes is a heap of those with something to send, the one furthest behind
// first.
type lanes []*lane

func (l lanes) Len() int           { return len(l) }
func (l lanes) Less(i, j int) bool { return l[i].at < l[j].at }
func (l lanes) Swap(i, j int)      { l[i], l[j] = l[j], l[i] }
func (l *lanes) Push(x any)        { *l = append(*l, x.(*lane)) }
func (l *lanes) Pop() any {
	old := *l
	x := old[len(old)-1]
	old[len(old)-1] = nil
	*l = old[:len(old)-1]
	return x
}

func newLine(bytesPerSecond float64) *line {
	return &line{rate: bytesPerSecond, orgs: map[string]*lane{}}
}

// member is one flow's place on the line.
type member struct {
	line        *line
	org, person *lane
	leave       func()
}

func (l *line) join(tenant, subject string, weight int64) *member {
	l.mu.Lock()
	defer l.mu.Unlock()
	org := l.orgs[tenant]
	if org == nil {
		org = &lane{weight: float64(weight), people: map[string]*lane{}}
		l.orgs[tenant] = org
	}
	person := org.people[subject]
	if person == nil {
		person = &lane{weight: 1}
		org.people[subject] = person
	}
	org.members++
	person.members++
	return &member{line: l, org: org, person: person, leave: func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if person.members--; person.members == 0 {
			delete(org.people, subject)
		}
		if org.members--; org.members == 0 {
			delete(l.orgs, tenant)
		}
	}}
}

// wait returns when it is this flow's turn to pass n bytes.
func (m *member) wait(ctx context.Context, n int) error {
	l := m.line
	l.mu.Lock()
	t := &turn{bytes: n, ready: make(chan struct{})}
	m.person.turns = append(m.person.turns, t)
	enqueue(&m.org.ready, m.person, m.org.clock)
	enqueue(&l.ready, m.org, l.clock)
	l.serve()
	select {
	case <-t.ready:
	default:
		l.waits++
	}
	l.mu.Unlock()
	select {
	case <-t.ready:
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		t.gone = true
		l.mu.Unlock()
		return ctx.Err()
	}
}

// enqueue puts a lane in line. One that had nothing to send starts now; it
// has not saved up the time in between.
func enqueue(ready *lanes, x *lane, clock float64) {
	if x.queued {
		return
	}
	x.at, x.queued = max(x.at, clock), true
	heap.Push(ready, x)
}

// serve lets pass what the line has room for and sets the timer for the rest.
// The caller holds the lock.
func (l *line) serve() {
	now := time.Now()
	if early := now.Add(-catchUp); l.next.Before(early) {
		l.next = early
	}
	for len(l.ready) > 0 && !l.next.After(now) {
		org := l.ready[0]
		person := org.ready[0]
		t := person.turns[0]
		person.turns[0] = nil
		person.turns = person.turns[1:]
		if !t.gone {
			n := float64(t.bytes)
			l.clock, org.clock = org.at, person.at
			org.at += n / org.weight
			person.at += n
			l.next = l.next.Add(time.Duration(n / l.rate * float64(time.Second)))
			close(t.ready)
		}
		settle(&org.ready, person, len(person.turns) > 0)
		settle(&l.ready, org, len(org.ready) > 0)
	}
	if len(l.ready) > 0 && !l.armed {
		l.armed = true
		l.timer = time.AfterFunc(max(l.next.Sub(now), 0), func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.armed = false
			l.serve()
		})
	}
}

// settle moves the first lane of a heap to where it now belongs.
func settle(ready *lanes, x *lane, more bool) {
	if more {
		heap.Fix(ready, 0)
		return
	}
	heap.Pop(ready)
	x.queued = false
}

// waited is how many turns were not immediate.
func (l *line) waited() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.waits
}

// copy is io.Copy that waits for its turn before each write. Without a line
// it is io.Copy.
func (m *member) copy(ctx context.Context, dst io.Writer, src io.Reader) error {
	if m == nil {
		_, err := io.Copy(dst, src)
		return err
	}
	buf := make([]byte, chunk)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if err := m.wait(ctx, n); err != nil {
				return err
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
