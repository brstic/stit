package control

import "testing"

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
