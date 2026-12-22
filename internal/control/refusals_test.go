package control

import (
	"context"
	"sync"
	"testing"

	"github.com/brstic/stit/internal/store"
)

// Half a percentage point is enough to halt when it cannot be chance, and
// only against both the same instances before and the stable ones now.
func TestASmallRiseOfRefusals(t *testing.T) {
	stable := &PolicyRef{Number: 1, Hash: "old"}
	fleet := func(events, now, before, others int64) []Instance {
		return []Instance{
			{Name: "canary", Outcomes: Outcomes{Policy: "new", Events: events, Denied: now}, OutcomesBefore: Outcomes{Policy: "old", Events: events, Denied: before}},
			{Name: "other", Outcomes: Outcomes{Policy: "old", Events: events, Denied: others}},
		}
	}
	for name, c := range map[string]struct {
		insts []Instance
		halt  bool
	}{
		"2.0 to 2.6 % of 100,000":             {fleet(100_000, 2_600, 2_000, 2_000), true},
		"2.0 to 2.4 %":                        {fleet(100_000, 2_400, 2_000, 2_000), false},
		"2.0 to 2.6 % of 2,000 may be chance": {fleet(2_000, 52, 40, 40), false},
		"2 to 6 % of 2,000 is not":            {fleet(2_000, 120, 40, 40), true},
		"always refused more than others":     {fleet(100_000, 2_600, 2_600, 1_000), false},
		"everybody refuses more now":          {fleet(100_000, 2_600, 2_000, 2_600), false},
		"too few events":                      {fleet(1_000, 90, 20, 20), false},
	} {
		s := &Server{}
		if got := s.refusalsRose(c.insts, "new", stable); (got != nil) != c.halt {
			t.Errorf("%s: %+v", name, got)
		}
	}
	s := &Server{}
	s.Config.RefusalHalt.Rise = -1
	if got := s.refusalsRose(fleet(100_000, 2_600, 2_000, 2_000), "new", stable); got != nil {
		t.Errorf("turned off, yet %+v", got)
	}
}

// spyStore notes which transactions were allowed the kept connections.
type spyStore struct {
	store.Store
	mu     sync.Mutex
	urgent map[bool]int
}

func (s *spyStore) Tx(ctx context.Context, tenant string, fn func(store.Tx) error) error {
	s.mu.Lock()
	s.urgent[store.IsUrgent(ctx)]++
	s.mu.Unlock()
	return s.Store.Tx(ctx, tenant, fn)
}

func TestRevocationIsUrgentWork(t *testing.T) {
	h, _ := released(t)
	spy := &spyStore{Store: h.Server.Store}
	h.Server.Store = spy
	during := func(f func()) (urgent, ordinary int) {
		spy.urgent = map[bool]int{}
		f()
		return spy.urgent[true], spy.urgent[false]
	}
	if u, o := during(func() { h.Do("oto", "GET", "/v1/services", nil) }); u != 0 || o == 0 {
		t.Errorf("a list: %d urgent, %d ordinary", u, o)
	}
	if u, o := during(func() {
		want(t, h.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]any{"reason": "check"}), 202, "")
	}); u == 0 || o != 0 {
		t.Errorf("a revocation: %d urgent, %d ordinary", u, o)
	}
	// What instances report may be a flood, so it is not urgent itself.
	if u, _ := during(func() { h.NewInstance(connector(3)).Sync() }); u != 0 {
		t.Errorf("a report used %d urgent transactions", u)
	}
}
