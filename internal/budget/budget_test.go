package budget

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var t0 = time.Unix(1797465600, 0)

// The arithmetic from the specification: read = 1, search = 10, report = 100,
// 3000 units per minute allow at most 30 reports or an equivalent mixture.
func TestWeightedBudget(t *testing.T) {
	ctx := context.Background()
	l := NewMemory()
	r := func(cost int64) []Reservation {
		return []Reservation{{Key: "t/workshop", Limit: 3000, Cost: cost, Window: time.Minute}}
	}
	for i := 0; i < 30; i++ {
		if res, _ := l.Reserve(ctx, t0, r(100)); !res.OK {
			t.Fatalf("report %d refused", i+1)
		}
	}
	res, _ := l.Reserve(ctx, t0, r(100))
	if res.OK || res.Exceeded != "t/workshop" || res.RetryAfter != time.Minute {
		t.Fatalf("31st report: %+v", res)
	}
	if res, _ := l.Reserve(ctx, t0, r(1)); res.OK {
		t.Fatal("a read fitted into an exhausted budget")
	}
	// A new window starts clean.
	if res, _ := l.Reserve(ctx, t0.Add(time.Minute), r(100)); !res.OK {
		t.Fatal("budget did not reset")
	}
	l2 := NewMemory()
	for i := 0; i < 20; i++ {
		l2.Reserve(ctx, t0, r(100)) // 2000
	}
	for i := 0; i < 90; i++ {
		l2.Reserve(ctx, t0, r(10)) // 900
	}
	for i := 0; i < 100; i++ {
		if res, _ := l2.Reserve(ctx, t0, r(1)); !res.OK { // 100
			t.Fatalf("read %d refused inside the mixture", i)
		}
	}
	if u, _ := l2.Usage(ctx, t0, "t/workshop", time.Minute); u != 3000 {
		t.Fatalf("usage %d", u)
	}
	if res, _ := l2.Reserve(ctx, t0, r(1)); res.OK {
		t.Fatal("mixture exceeded 3000")
	}
}

func TestAllOrNothing(t *testing.T) {
	ctx := context.Background()
	l := NewMemory()
	rs := []Reservation{
		{Key: "p/mila", Limit: 30, Cost: 10, Window: time.Minute},
		{Key: "t/workshop", Limit: 15, Cost: 10, Window: time.Minute},
	}
	if res, _ := l.Reserve(ctx, t0, rs); !res.OK {
		t.Fatal("first refused")
	}
	res, _ := l.Reserve(ctx, t0, rs)
	if res.OK || res.Exceeded != "t/workshop" {
		t.Fatalf("second: %+v", res)
	}
	// The principal budget must not have been charged for the refused call.
	if u, _ := l.Usage(ctx, t0, "p/mila", time.Minute); u != 10 {
		t.Fatalf("principal charged for a refused reservation: %d", u)
	}
}

func TestNormalize(t *testing.T) {
	n, err := Normalize([]Reservation{
		{Key: "b", Limit: 10, Cost: 1, Window: time.Minute},
		{Key: "a", Limit: 10, Cost: 1, Window: time.Minute},
		{Key: "b", Limit: 5, Cost: 2, Window: time.Minute},
	})
	if err != nil || len(n) != 2 || n[0].Key != "a" || n[1].Cost != 3 || n[1].Limit != 5 {
		t.Fatalf("normalize: %+v %v", n, err)
	}
	for _, bad := range []Reservation{{Key: "", Limit: 1, Cost: 1, Window: time.Second}, {Key: "k", Limit: 1, Cost: -1, Window: time.Second}, {Key: "k", Limit: 1, Cost: 1}} {
		if _, err := Normalize([]Reservation{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// 1000 clients spread their consumption across identities; the shared
// ceiling still holds exactly.
func TestConcurrentSharedCeiling(t *testing.T) {
	ctx := context.Background()
	l := NewMemory()
	var ok int64
	var wg sync.WaitGroup
	for i := 0; i < 1000; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := l.Reserve(ctx, t0, []Reservation{
				{Key: "p/user-" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)), Limit: 1000, Cost: 100, Window: time.Minute},
				{Key: "s/reports", Limit: 3000, Cost: 100, Window: time.Minute},
			})
			if err == nil && res.OK {
				atomic.AddInt64(&ok, 1)
			}
		}(i)
	}
	wg.Wait()
	if ok != 30 {
		t.Fatalf("%d reports granted, ceiling is 30", ok)
	}
}

func TestUnavailableFailsClosed(t *testing.T) {
	if res, err := (Unavailable{}).Reserve(context.Background(), t0, nil); err == nil || res.OK {
		t.Fatal("unavailable ledger granted budget")
	}
}

func TestSharesStayWithinTheLimit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pair := []Share{{NewMemory(), 2}, {NewMemory(), 2}}
	passed := func(key string, limit, cost int64, tries int) (n int) {
		for i := range tries {
			r, err := pair[i%2].Reserve(context.Background(), now, []Reservation{{Key: key, Limit: limit, Cost: cost, Window: time.Minute}})
			if err != nil {
				t.Fatal(err)
			}
			if r.OK {
				n++
			}
		}
		return n
	}
	if n := passed("a", 31, 1, 100); n != 30 {
		t.Errorf("31 units shared by two let %d through", n)
	}
	// More than a share, but within the limit: once each.
	if n := passed("b", 30, 20, 10); n != 2 {
		t.Errorf("a request of 20 of 30 units passed %d times", n)
	}
	if n := passed("c", 10, 20, 10); n != 0 {
		t.Errorf("a request above the limit passed %d times", n)
	}
	one := Share{NewMemory(), 0}
	if r, err := one.Reserve(context.Background(), now, []Reservation{{Key: "d", Limit: 5, Cost: 5, Window: time.Minute}}); err != nil || !r.OK {
		t.Errorf("a single gateway: %+v %v", r, err)
	}
}
