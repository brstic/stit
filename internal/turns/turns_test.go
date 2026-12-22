package turns

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestTurns(t *testing.T) {
	q := New(1)
	ctx := context.Background()
	give := q.Take(ctx, "loud", 0)
	served := make(chan string)
	wait := func(org string, waiting int) {
		go func() {
			done := q.Take(ctx, org, time.Minute)
			served <- org
			done()
		}()
		for n := 0; n < waiting; time.Sleep(time.Millisecond) {
			q.mu.Lock()
			n = 0
			for _, w := range q.waiting {
				n += len(w)
			}
			q.mu.Unlock()
		}
	}
	for i := range 4 {
		wait("loud", i+1)
	}
	wait("quiet", 5)
	if q.Take(ctx, "quiet", time.Millisecond) != nil {
		t.Fatal("two at once")
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if q.Take(gone, "third", time.Minute) != nil {
		t.Fatal("served somebody who had left")
	}
	give()
	var got []string
	for range 5 {
		got = append(got, <-served)
	}
	if want := []string{"loud", "quiet", "loud", "loud", "loud"}; !slices.Equal(got, want) {
		t.Errorf("served %v, want %v", got, want)
	}
	// Nothing is lost on the way: the one place is free again.
	if give = q.Take(ctx, "quiet", time.Second); give == nil {
		t.Fatal("a place was lost")
	}
	give()
	if q.free != 1 || len(q.waiting) != 0 || len(q.order) != 0 {
		t.Errorf("left behind: %d free, %v, %v", q.free, q.waiting, q.order)
	}
}
