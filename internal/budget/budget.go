// Package budget implements cost budgets as atomic reservations.
//
// The unit is a weighted cost, not a request count: a read may cost 1, a
// search 10 and a report 100, so a budget of 3000 units per minute allows at
// most 30 reports or an equivalent mixture. A single request usually has to
// fit several budgets at once (the principal, the tenant, the service); the
// reservation is all or nothing across all of them.
//
// For anything binding the ledger must be one consistent store shared by all
// instances. Giving each of three regions "30 per minute" would permit 90;
// the consistent ledger is what makes the ceiling a guarantee.
package budget

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// Reservation asks for Cost units of the budget Key, which is limited to
// Limit units per Window.
type Reservation struct {
	Key    string        `json:"key"`
	Limit  int64         `json:"limit"`
	Cost   int64         `json:"cost"`
	Window time.Duration `json:"window"`
}

// Result describes the outcome of Reserve.
type Result struct {
	OK bool
	// Exceeded is the first key that had no room.
	Exceeded string
	// RetryAfter is how long until that key's window resets.
	RetryAfter time.Duration
}

// ErrInvalid is returned for malformed reservations.
var ErrInvalid = errors.New("budget: invalid reservation")

// Ledger reserves budget atomically.
type Ledger interface {
	// Reserve adds every reservation's cost to its key's current window if
	// and only if none of them would exceed its limit. An error means the
	// ledger could not decide; callers must treat that as a denial.
	Reserve(ctx context.Context, now time.Time, rs []Reservation) (Result, error)
	// Usage returns the units used in the current window of key.
	Usage(ctx context.Context, now time.Time, key string, window time.Duration) (int64, error)
}

// Unlimited is a ledger that never refuses and never records, for asking what
// the rules say: a simulation or a policy test consumes nobody's budget.
type Unlimited struct{}

// Reserve always has room.
func (Unlimited) Reserve(context.Context, time.Time, []Reservation) (Result, error) {
	return Result{OK: true}, nil
}

// Usage is always zero.
func (Unlimited) Usage(context.Context, time.Time, string, time.Duration) (int64, error) {
	return 0, nil
}

// WindowStart returns the start of the fixed window containing now.
func WindowStart(now time.Time, window time.Duration) time.Time {
	return now.Truncate(window)
}

// Normalize validates reservations, merges duplicates of the same key and
// sorts them. A stable order lets a transactional ledger lock rows without
// deadlocks.
func Normalize(rs []Reservation) ([]Reservation, error) {
	merged := map[string]*Reservation{}
	for _, r := range rs {
		if r.Key == "" || r.Cost < 0 || r.Limit < 0 || r.Window <= 0 {
			return nil, ErrInvalid
		}
		id := r.Key + "\x00" + r.Window.String()
		if m, ok := merged[id]; ok {
			m.Cost += r.Cost
			if r.Limit < m.Limit {
				m.Limit = r.Limit
			}
			continue
		}
		c := r
		merged[id] = &c
	}
	out := make([]Reservation, 0, len(merged))
	for _, r := range merged {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Window < out[j].Window
	})
	return out, nil
}

// Memory is an in-process Ledger. It is exact for a single process and is
// what tests and single node installations use.
type Memory struct {
	mu      sync.Mutex
	windows map[memKey]int64
	lastGC  time.Time
}

type memKey struct {
	key    string
	window time.Duration
	start  int64
}

// NewMemory returns an empty ledger.
func NewMemory() *Memory { return &Memory{windows: map[memKey]int64{}} }

// Reserve implements Ledger.
func (m *Memory) Reserve(_ context.Context, now time.Time, rs []Reservation) (Result, error) {
	norm, err := Normalize(rs)
	if err != nil {
		return Result{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gc(now)
	for _, r := range norm {
		k := memKey{r.Key, r.Window, WindowStart(now, r.Window).UnixNano()}
		if m.windows[k]+r.Cost > r.Limit {
			return Result{Exceeded: r.Key, RetryAfter: WindowStart(now, r.Window).Add(r.Window).Sub(now)}, nil
		}
	}
	for _, r := range norm {
		k := memKey{r.Key, r.Window, WindowStart(now, r.Window).UnixNano()}
		m.windows[k] += r.Cost
	}
	return Result{OK: true}, nil
}

// Usage implements Ledger.
func (m *Memory) Usage(_ context.Context, now time.Time, key string, window time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.windows[memKey{key, window, WindowStart(now, window).UnixNano()}], nil
}

func (m *Memory) gc(now time.Time) {
	if now.Sub(m.lastGC) < time.Minute && !now.Before(m.lastGC) {
		return
	}
	m.lastGC = now
	for k := range m.windows {
		if time.Unix(0, k.start).Add(2 * k.window).Before(now) {
			delete(m.windows, k)
		}
	}
}

// Share is the part of every limit that one of N equal instances may give out
// when they do not share a ledger. Together they stay within the limit without
// asking each other; what an instance does not use, the others do not get.
type Share struct {
	Ledger
	N int
}

// Reserve implements Ledger. A cost above the instance's part passes if
// nothing else was spent in the window: otherwise such a request could never
// be made, although the limit itself has room for it.
func (s Share) Reserve(ctx context.Context, now time.Time, rs []Reservation) (Result, error) {
	if s.N > 1 {
		// Merged first: the parts of one request count together.
		norm, err := Normalize(rs)
		if err != nil {
			return Result{}, err
		}
		for i := range norm {
			norm[i].Limit = max(norm[i].Limit/int64(s.N), min(norm[i].Cost, norm[i].Limit))
		}
		rs = norm
	}
	return s.Ledger.Reserve(ctx, now, rs)
}

// Unavailable is a Ledger that always fails, used to prove that enforcement
// points fail closed when the quota store is unreachable.
type Unavailable struct{}

// Reserve implements Ledger.
func (Unavailable) Reserve(context.Context, time.Time, []Reservation) (Result, error) {
	return Result{}, errors.New("budget: ledger unavailable")
}

// Usage implements Ledger.
func (Unavailable) Usage(context.Context, time.Time, string, time.Duration) (int64, error) {
	return 0, errors.New("budget: ledger unavailable")
}
