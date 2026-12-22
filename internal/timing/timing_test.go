package timing

import (
	"testing"
	"time"
)

func TestQuantileIsCloseAndSumsAddUp(t *testing.T) {
	var a, b Histogram
	for i := 1; i <= 10000; i++ {
		h := &a
		if i%2 == 0 {
			h = &b
		}
		h.Observe(time.Duration(i) * time.Microsecond)
	}
	sum := a.Counts().Plus(b.Counts())
	if sum.Total() != 10000 || !sum.Valid() {
		t.Fatalf("total %d", sum.Total())
	}
	for q, want := range map[float64]time.Duration{0.5: 5 * time.Millisecond, 0.99: 9900 * time.Microsecond, 1: 10 * time.Millisecond} {
		if got := sum.Quantile(q); got < want || float64(got) > 1.1*float64(want) {
			t.Errorf("q%v = %v, want within 10%% above %v", q, got, want)
		}
	}
}

func TestExtremesAndHostileCounts(t *testing.T) {
	var h Histogram
	h.Observe(-time.Second)
	h.Observe(0)
	h.Observe(time.Hour)
	if c := h.Counts(); c.Total() != 3 || c[0] != 2 || len(c) != Buckets {
		t.Fatalf("%v", c)
	}
	var none *Histogram
	none.Observe(time.Second)
	if none.Counts().Total() != 0 || none.Counts().Quantile(0.99) != 0 {
		t.Fatal("a nil histogram counted")
	}
	for _, c := range []Counts{{-1}, {most + 1}, make(Counts, Buckets+1)} {
		if c.Valid() {
			t.Errorf("accepted %d buckets starting with %d", len(c), c[0])
		}
	}
}

func TestAbove(t *testing.T) {
	var h Histogram
	for _, d := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 100 * time.Millisecond, time.Hour} {
		h.Observe(d)
	}
	c := h.Counts()
	for d, want := range map[time.Duration]int64{0: 4, 5 * time.Millisecond: 3, 100 * time.Millisecond: 1, 2 * time.Hour: 0} {
		if got := c.Above(d); got != want {
			t.Errorf("above %v: %d, want %d", d, got, want)
		}
	}
}
