package relay

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testRate = 20 << 20

// greedy keeps n flows of one person busy and counts what they pass.
func greedy(ctx context.Context, wg *sync.WaitGroup, l *line, tenant, subject string, weight int64, n int) *atomic.Int64 {
	var passed atomic.Int64
	for range n {
		m := l.join(tenant, subject, weight)
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer m.leave()
			for m.wait(ctx, chunk) == nil {
				passed.Add(chunk)
			}
		}()
	}
	return &passed
}

func share(part, whole int64) float64 { return float64(part) / float64(whole) }

func TestBandwidthIsDivided(t *testing.T) {
	for _, c := range []struct {
		name string
		add  func(context.Context, *sync.WaitGroup, *line) (one, other *atomic.Int64)
		want float64 // the first one's part of both
	}{
		{"one organisation with fifty flows, one with one", func(ctx context.Context, wg *sync.WaitGroup, l *line) (_, _ *atomic.Int64) {
			return greedy(ctx, wg, l, "a", "x", 1, 50), greedy(ctx, wg, l, "b", "y", 1, 1)
		}, 0.5},
		{"one person with fifty flows, a colleague with one", func(ctx context.Context, wg *sync.WaitGroup, l *line) (_, _ *atomic.Int64) {
			return greedy(ctx, wg, l, "a", "x", 1, 50), greedy(ctx, wg, l, "a", "y", 1, 1)
		}, 0.5},
		{"an organisation with three shares", func(ctx context.Context, wg *sync.WaitGroup, l *line) (_, _ *atomic.Int64) {
			return greedy(ctx, wg, l, "a", "x", 3, 4), greedy(ctx, wg, l, "b", "y", 1, 4)
		}, 0.75},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			var wg sync.WaitGroup
			l := newLine(testRate)
			begin := time.Now()
			one, other := c.add(ctx, &wg, l)
			wg.Wait()
			all := one.Load() + other.Load()
			if got := share(one.Load(), all); got < c.want-0.05 || got > c.want+0.05 {
				t.Errorf("the first one got %.2f of the line, want %.2f", got, c.want)
			}
			// Never more than the line carries.
			if limit := testRate*(time.Since(begin)+catchUp).Seconds() + 2*chunk; float64(all) > limit {
				t.Errorf("%d bytes passed, the line carries %.0f", all, limit)
			}
			if len(l.orgs) != 0 {
				t.Errorf("%d organisations are still known", len(l.orgs))
			}
		})
	}
}

// Someone alone has the whole line: nothing is set aside for the absent.
func TestNobodyWaitsForTheAbsent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	l := newLine(testRate)
	idle := l.join("b", "y", 1)
	defer idle.leave()
	passed := greedy(ctx, &wg, l, "a", "x", 1, 4)
	wg.Wait()
	if got := share(passed.Load(), testRate/2); got < 0.85 {
		t.Errorf("only %.2f of the line was used", got)
	}
}

// Whoever types into a terminal is not held up by the transfers of others.
func TestSmallMessagesPassAFullLine(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	l := newLine(testRate)
	greedy(ctx, &wg, l, "a", "x", 1, 200)
	typist := l.join("a", "y", 1)
	time.Sleep(50 * time.Millisecond)
	var worst time.Duration
	for range 50 {
		begin := time.Now()
		if err := typist.wait(ctx, 100); err != nil {
			t.Fatal(err)
		}
		worst = max(worst, time.Since(begin))
		time.Sleep(5 * time.Millisecond)
	}
	typist.leave()
	cancel()
	wg.Wait()
	// In a common queue it would be 200 turns: 156 ms.
	if worst > 60*time.Millisecond {
		t.Errorf("a keystroke waited %v", worst)
	}
}

// Flows that end while they wait leave nothing behind that stops the others.
func TestLeavingWhileWaiting(t *testing.T) {
	l := newLine(1 << 20)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	greedy(ctx, &wg, l, "a", "x", 1, 100)
	wg.Wait()
	m := l.join("a", "x", 1)
	defer m.leave()
	late, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	begin := time.Now()
	if err := m.wait(late, chunk); err != nil || time.Since(begin) > time.Second {
		t.Errorf("%v after %v", err, time.Since(begin))
	}
}
