package anomaly

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/budget"
)

var t0 = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

func mustNew(t *testing.T, rules ...Rule) *Detector {
	t.Helper()
	d, err := New(rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAbsoluteThresholdRestrictsOneIdentityForAWhile(t *testing.T) {
	d := mustNew(t, Rule{Name: "refusals", Scope: Identity, Metric: "refused", Absolute: 20, Percent: 20, Minutes: 15})
	var got []Finding
	for i := 0; i < 50; i++ {
		got = append(got, d.Observe(t0.Add(time.Duration(i)*time.Second), Identity, "mallory", "refused", 1)...)
	}
	if len(got) != 1 || got[0].Value != 20 || got[0].Restriction == nil {
		t.Fatalf("findings: %+v", got)
	}
	r := got[0].Restriction
	if r.Key != "mallory" || r.Scope != Identity || r.Percent != 20 || r.Until.Sub(r.From) != 15*time.Minute {
		t.Fatalf("restriction: %+v", r)
	}
	// Somebody else is not affected, and neither is the process scope.
	if _, ok := d.Restriction(t0.Add(time.Minute), Identity, "alice"); ok {
		t.Fatal("a restriction leaked to another identity")
	}
	if _, ok := d.Restriction(t0.Add(time.Minute), Process, "mallory"); ok {
		t.Fatal("a restriction leaked to another scope")
	}
	if _, ok := d.Restriction(t0.Add(10*time.Minute), Identity, "mallory"); !ok {
		t.Fatal("the restriction is not in force")
	}
	// The clock lifts it.
	if _, ok := d.Restriction(t0.Add(16*time.Minute), Identity, "mallory"); ok {
		t.Fatal("the restriction outlived its time")
	}
	// It leaves capacity: 20% of 30 is 6, and never less than one.
	if r.Apply(30) != 6 || r.Apply(3) != 1 || r.Apply(1) != 1 || r.Apply(0) != 0 {
		t.Fatalf("apply: %d %d %d %d", r.Apply(30), r.Apply(3), r.Apply(1), r.Apply(0))
	}
}

func TestDeviationFromTheIdentitysOwnProfile(t *testing.T) {
	rule := Rule{Name: "cost", Scope: Identity, Metric: "cost", Factor: 5, MinWindows: 30, Floor: 50, Percent: 50, Minutes: 10}
	d := mustNew(t, rule)
	now := t0
	// Forty ordinary minutes: about 10 units each.
	for i := 0; i < 40; i++ {
		if f := d.Observe(now, Identity, "sava", "cost", int64(8+i%5)); len(f) != 0 {
			t.Fatalf("an ordinary minute was flagged: %+v", f)
		}
		now = now.Add(time.Minute)
	}
	// A heavy user with a high profile is not flagged at the same volume.
	for i := 0; i < 40; i++ {
		d.Observe(t0.Add(time.Duration(i)*time.Minute), Identity, "reports-bot", "cost", 400)
	}
	if f := d.Observe(now, Identity, "reports-bot", "cost", 450); len(f) != 0 {
		t.Fatalf("a normal minute of a heavy identity was flagged: %+v", f)
	}
	// Sava at 400 in one minute is forty times his usual.
	var got []Finding
	for i := 0; i < 8; i++ {
		got = append(got, d.Observe(now.Add(time.Duration(i)*time.Second), Identity, "sava", "cost", 50)...)
	}
	if len(got) != 1 || got[0].Baseline < 8 || got[0].Baseline > 13 || got[0].Value != 100 {
		t.Fatalf("findings: %+v", got)
	}
	// Below the floor nothing fires, whatever the ratio.
	d2 := mustNew(t, rule)
	for i := 0; i < 40; i++ {
		d2.Observe(t0.Add(time.Duration(i)*time.Minute), Identity, "quiet", "cost", 1)
	}
	if f := d2.Observe(t0.Add(41*time.Minute), Identity, "quiet", "cost", 40); len(f) != 0 {
		t.Fatalf("a value under the floor was flagged: %+v", f)
	}
	// A new identity has no profile yet: only absolute rules can speak.
	if f := d.Observe(now, Identity, "new-hire", "cost", 5000); len(f) != 0 {
		t.Fatalf("an identity without a profile was flagged by a relative rule: %+v", f)
	}
}

func TestLearningStopsDuringAnIncident(t *testing.T) {
	d := mustNew(t, Rule{Name: "cost", Scope: Identity, Metric: "cost", Factor: 5, MinWindows: 30, Floor: 50, Percent: 50, Minutes: 10})
	now := t0
	for i := 0; i < 40; i++ {
		d.Observe(now, Identity, "sava", "cost", 10)
		d.Observe(now, Identity, "lena", "cost", 10)
		now = now.Add(time.Minute)
	}
	if f := d.Observe(now, Identity, "sava", "cost", 300); len(f) != 1 {
		t.Fatalf("the spike was not found: %+v", f)
	}
	inc := d.Incident()
	if !inc.Open || inc.Finding == "" {
		t.Fatalf("no incident: %+v", inc)
	}
	// The attack goes on for two hours, slowly enough to look like a new
	// normal - for sava and, through another account, for lena. None of it
	// is learned.
	for i := 0; i < 120; i++ {
		now = now.Add(time.Minute)
		d.Observe(now, Identity, "sava", "cost", 300)
		d.Observe(now, Identity, "lena", "cost", 45)
	}
	// Somebody confirms the incident is over.
	if err := d.Resume(now, ""); err == nil {
		t.Fatal("learning resumed without a name")
	}
	now = now.Add(time.Minute)
	if err := d.Resume(now, "oto"); err != nil {
		t.Fatal(err)
	}
	if inc := d.Incident(); inc.Open || inc.ResumedBy != "oto" {
		t.Fatalf("incident after resume: %+v", inc)
	}
	// The profiles are what they were before: the same spike is a spike.
	now = now.Add(2 * time.Minute)
	f := d.Observe(now, Identity, "sava", "cost", 300)
	if len(f) != 1 || f[0].Baseline > 12 {
		t.Fatalf("the attack was learned as normal: %+v", f)
	}
	now = now.Add(time.Minute)
	if f := d.Observe(now, Identity, "lena", "cost", 60); len(f) != 1 || f[0].Baseline > 12 {
		t.Fatalf("the slow attack was learned as normal: %+v", f)
	}
}

func TestTheAutomaticReactionCannotBeWide(t *testing.T) {
	for name, r := range map[string]Rule{
		"everyone":       {Name: "x", Scope: "global", Metric: "refused", Absolute: 1, Percent: 50, Minutes: 5},
		"a site":         {Name: "x", Scope: "site", Metric: "refused", Absolute: 1, Percent: 50, Minutes: 5},
		"to nothing":     {Name: "x", Scope: Identity, Metric: "refused", Absolute: 1, Percent: 0, Minutes: 5},
		"under reserve":  {Name: "x", Scope: Identity, Metric: "refused", Absolute: 1, Percent: 5, Minutes: 5},
		"for a day":      {Name: "x", Scope: Identity, Metric: "refused", Absolute: 1, Percent: 50, Minutes: 24 * 60},
		"forever":        {Name: "x", Scope: Identity, Metric: "refused", Absolute: 1, Percent: 50, Minutes: 0},
		"no threshold":   {Name: "x", Scope: Identity, Metric: "refused", Percent: 50, Minutes: 5},
		"factor below 1": {Name: "x", Scope: Identity, Metric: "refused", Factor: 0.5, Percent: 50, Minutes: 5},
	} {
		if _, err := New([]Rule{r}, nil); err == nil {
			t.Errorf("%s: the rule was accepted", name)
		}
	}
	// Many identities at once: every one of them is restricted on its own,
	// and the wider step is a sentence for people.
	d := mustNew(t, Rule{Name: "refusals", Scope: Identity, Metric: "refused", Absolute: 5, Percent: 20, Minutes: 15})
	var last Finding
	for i := 0; i < 12; i++ {
		f := d.Observe(t0.Add(time.Duration(i)*time.Second), Identity, "bot-"+string(rune('a'+i)), "refused", 5)
		if len(f) != 1 || f[0].Restriction == nil || f[0].Restriction.Key != "bot-"+string(rune('a'+i)) {
			t.Fatalf("bot %d: %+v", i, f)
		}
		last = f[0]
	}
	if !strings.Contains(last.Recommendation, "named approvers") {
		t.Fatalf("no recommendation for the wide pattern: %+v", last)
	}
	if rs := d.Restrictions(t0.Add(time.Minute)); len(rs) != 12 {
		t.Fatalf("%d restrictions", len(rs))
	}
	if _, ok := d.Restriction(t0.Add(time.Minute), Identity, "alice"); ok {
		t.Fatal("an identity that did nothing is restricted")
	}
	// An exempt key is reported and left alone.
	d, _ = New([]Rule{{Name: "refusals", Scope: Identity, Metric: "refused", Absolute: 5, Percent: 20, Minutes: 15}}, func(_ Scope, key string) bool { return key == "oto" })
	f := d.Observe(t0, Identity, "oto", "refused", 9)
	if len(f) != 1 || f[0].Restriction != nil || f[0].Recommendation == "" {
		t.Fatalf("exempt key: %+v", f)
	}
}

func TestRulesChangeOnlyWithASecondPerson(t *testing.T) {
	d := mustNew(t, DefaultRules()...)
	looser := []Rule{{Name: "refusals-absolute", Scope: Identity, Metric: "refused", Absolute: 100000, Percent: 99, Minutes: 1}}
	if _, err := d.Propose(t0, looser, "oto", ""); err == nil {
		t.Fatal("a proposal without a reason was taken")
	}
	if _, err := d.Propose(t0, []Rule{{Name: "x", Scope: "global", Metric: "m", Absolute: 1, Percent: 50, Minutes: 5}}, "oto", "why not"); err == nil {
		t.Fatal("a wide rule was taken as a proposal")
	}
	p, err := d.Propose(t0, looser, "oto", "too many alarms")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Rules()) != len(DefaultRules()) {
		t.Fatal("a proposal changed the rules")
	}
	if _, err := d.Confirm(p.ID, "oto"); err != ErrSamePerson {
		t.Fatalf("self confirmation: %v", err)
	}
	if _, err := d.Confirm("rp-0", "vera"); err != ErrNotFound {
		t.Fatalf("unknown proposal: %v", err)
	}
	if _, err := d.Confirm(p.ID, "vera"); err != nil {
		t.Fatal(err)
	}
	if rs := d.Rules(); len(rs) != 1 || rs[0].Absolute != 100000 || len(d.Proposals()) != 0 {
		t.Fatalf("rules after confirmation: %+v", rs)
	}
}

func TestLiftAndLimiter(t *testing.T) {
	d := mustNew(t, Rule{Name: "refusals", Scope: Identity, Metric: "refused", Absolute: 5, Percent: 20, Minutes: 15},
		Rule{Name: "process", Scope: Process, Metric: "refused", Absolute: 5, Percent: 50, Minutes: 15})
	f := d.Observe(t0, Identity, "mallory", "refused", 5)
	d.Observe(t0, Process, "support-desk", "refused", 5)
	mem := budget.NewMemory()
	l := Limiter{Ledger: mem, Lookup: func(now time.Time, tenant string, scope Scope, key string) (Restriction, bool) {
		if tenant != "workshop" {
			return Restriction{}, false
		}
		return d.Restriction(now, scope, key)
	}}
	ctx := context.Background()
	reserve := func(now time.Time, keys ...string) bool {
		var rs []budget.Reservation
		for _, k := range keys {
			rs = append(rs, budget.Reservation{Key: k, Limit: 10, Cost: 1, Window: time.Minute})
		}
		res, err := l.Reserve(ctx, now, rs)
		if err != nil {
			t.Fatal(err)
		}
		return res.OK
	}
	count := func(now time.Time, keys ...string) int {
		n := 0
		for i := 0; i < 20 && reserve(now, keys...); i++ {
			n++
		}
		return n
	}
	now := t0.Add(time.Minute)
	// 20% of 10 for the restricted identity; the organisation's shared
	// budget in the same reservation keeps its limit.
	if n := count(now, "op/p/workshop/shop-web/mallory", "op/t/workshop/shop-web"); n != 2 {
		t.Fatalf("restricted identity got %d of 10", n)
	}
	if n := count(now, "op/p/workshop/shop-web/alice", "op/t/workshop/shop-web"); n != 8 {
		t.Fatalf("another identity got %d of the 8 left in the shared budget", n)
	}
	// The same name in another organisation is another identity.
	if n := count(now, "op/p/rival/shop-web/mallory"); n != 10 {
		t.Fatalf("the restriction crossed organisations: %d", n)
	}
	// A restricted process: everybody who comes through it gets half.
	if n := count(now, "op/p/workshop/support-desk/sava"); n != 5 {
		t.Fatalf("identity behind a restricted process got %d of 10", n)
	}
	// Sessions use the same identity; amounts of money are not scaled.
	if n := count(now, "acc/p/workshop/orders-db/mallory"); n != 2 {
		t.Fatalf("restricted identity opened %d sessions", n)
	}
	if n := count(now, "amt/workshop/order.refund"); n != 10 {
		t.Fatalf("a shared amount budget was scaled: %d", n)
	}
	// An operator lifts it; the next window has the full limit.
	if _, err := d.Lift(f[0].Restriction.ID, ""); err == nil {
		t.Fatal("lifted without a name")
	}
	if _, err := d.Lift(f[0].Restriction.ID, "oto"); err != nil {
		t.Fatal(err)
	}
	if n := count(now.Add(time.Minute), "op/p/workshop/shop-web/mallory"); n != 10 {
		t.Fatalf("after lifting: %d of 10", n)
	}
}
