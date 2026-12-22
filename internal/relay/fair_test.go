package relay

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/brstic/stit/internal/identity"
)

func serving(max int, tenants ...string) *Relay {
	r := &Relay{MaxFlows: max, conns: map[string][]*connector{}}
	for _, t := range tenants {
		r.conns[siteKey(t, "production", "dc")] = []*connector{{id: identity.ID{Tenant: t}}}
	}
	return r
}

// take asks for n flows and returns how many were given.
func take(r *Relay, tenant, subject string, n int) (got int) {
	for range n {
		if r.admit(tenant, subject) {
			got++
		}
	}
	return got
}

func TestOneOrganisationCannotTakeEveryFlow(t *testing.T) {
	r := serving(100, "a", "b")
	greedy := 0
	for i := range 50 {
		greedy += take(r, "a", fmt.Sprint("p", i), 10)
	}
	if greedy != 75 {
		t.Fatalf("the first organisation holds %d of 100", greedy)
	}
	if got := take(r, "b", "mila", 1); got != 1 {
		t.Fatal("the second organisation has no access")
	}
	other := 1
	for i := range 50 {
		other += take(r, "b", fmt.Sprint("p", i), 10)
	}
	if other != 25 {
		t.Fatalf("the second organisation holds %d", other)
	}
	// What the first gives back goes to the one below its share.
	r.release("a", "p0")
	if take(r, "a", "p0", 1) != 0 || take(r, "b", "mila", 1) != 1 {
		t.Fatal("a freed place went to the organisation above its share")
	}
}

func TestOnePersonCannotTakeEveryFlow(t *testing.T) {
	r := serving(100, "a")
	if got := take(r, "a", "greedy", 200); got != 75 {
		t.Fatalf("one person holds %d of 100", got)
	}
	others := 0
	for i := range 40 {
		others += take(r, "a", fmt.Sprint("p", i), 1)
	}
	if others != 25 {
		t.Fatalf("%d others got in", others)
	}
}

func TestFlowsAreCountedExactly(t *testing.T) {
	r := serving(50, "a")
	var held atomic.Int64
	var wg sync.WaitGroup
	for i := range 400 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r.admit("a", fmt.Sprint("p", i)) {
				held.Add(1)
			}
		}()
	}
	wg.Wait()
	if held.Load() != 50 {
		t.Fatalf("%d flows admitted, the limit is 50", held.Load())
	}
	for i := range 400 {
		p := person{"a", fmt.Sprint("p", i)}
		if r.byPerson[p] > 0 {
			r.release(p.tenant, p.subject)
		}
	}
	if r.flows.Load() != 0 || len(r.byPerson) != 0 || len(r.byTenant) != 0 {
		t.Fatalf("left over: %d %v %v", r.flows.Load(), r.byPerson, r.byTenant)
	}
	// Without a limit nobody is refused.
	if got := take(serving(0, "a", "b"), "a", "p", 1000); got != 1000 {
		t.Fatalf("no limit, %d of 1000", got)
	}
}

func TestAnOrganisationCanHaveMoreShares(t *testing.T) {
	// Of 80 places the first has 40, the others 20 each. It holds 30, which
	// would be above an equal share, when the last quarter begins.
	for _, c := range []struct {
		weights map[string]int
		more    int
	}{{nil, 0}, {map[string]int{"a": 2}, 10}} {
		r := serving(80, "a", "b", "c")
		r.Weights = c.weights
		fill := func(tenant string, n int) (got int) {
			for i := range n {
				got += take(r, tenant, fmt.Sprint(tenant, r.flows.Load(), i), 1)
			}
			return got
		}
		if fill("a", 30)+fill("b", 20)+fill("c", 10) != 60 {
			t.Fatal("refused although there was room")
		}
		if got := fill("a", 40); got != c.more {
			t.Errorf("weights %v: %d more, want %d", c.weights, got, c.more)
		}
		if got := fill("c", 40); got < 10 {
			t.Errorf("weights %v: the smallest got only %d", c.weights, got)
		}
	}
}
