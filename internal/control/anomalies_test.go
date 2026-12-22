package control

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/anomaly"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/store"
)

// An identity that keeps asking for what it may not have gets less of what
// it may have, for a while, and nobody else is touched. Learning waits for a
// person; rules change with two.
func TestAnomalyReactionIsNarrowBoundedAndRecorded(t *testing.T) {
	mem := store.NewMemory()
	h := NewHarness(mem, start)
	mem.Clock = h.Now
	conn := h.NewInstance(connector(1))
	conn.Sync()
	if n, r := h.Release(examples.Workshop("target"), conn); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	for _, u := range []string{"mila", "oto", "vera"} {
		want(t, h.RegisterDevice(u), 201, "")
	}
	// Mila (database administrator) probes for the admin host: sixty
	// refusals within a minute.
	for i := 0; i < 60; i++ {
		r := h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "admin-ssh", "purpose": "maintenance"}, h.WithProof("mila"))
		if r.Status != 403 {
			t.Fatalf("probe %d: %d %s", i, r.Status, r.Raw)
		}
	}
	view := h.Do("ana", "GET", "/v1/anomalies", nil)
	want(t, view, 200, "")
	findings := view.Body["findings"].([]any)
	restrictions := view.Body["restrictions"].([]any)
	if len(findings) != 1 || len(restrictions) != 1 {
		t.Fatalf("findings and restrictions: %s", view.Raw)
	}
	res := restrictions[0].(map[string]any)
	if res["key"] != "mila" || res["scope"] != "identity" || res["percent"] != float64(20) {
		t.Fatalf("restriction: %v", res)
	}
	from, _ := time.Parse(time.RFC3339, res["from"].(string))
	until, _ := time.Parse(time.RFC3339, res["until"].(string))
	if d := until.Sub(from); d <= 0 || d > time.Hour {
		t.Fatalf("the restriction lasts %s", d)
	}
	if view.Body["incident"].(map[string]any)["open"] != true {
		t.Fatalf("learning did not stop: %s", view.Raw)
	}
	if ev := h.Do("ana", "GET", "/v1/audit?actionPrefix=anomaly.&limit=10", nil); len(ev.Body["events"].([]any)) != 1 {
		t.Fatalf("the finding is not on the record: %s", ev.Raw)
	}
	// Her own work shrinks: 6 sessions an hour become 2.
	open := func(user, service string) Result {
		return h.Do(user, "POST", "/v1/sessions", map[string]string{"service": service, "purpose": "maintenance"}, h.WithProof(user))
	}
	want(t, open("mila", "orders-db"), 201, "")
	want(t, open("mila", "orders-db"), 201, "")
	want(t, open("mila", "orders-db"), 429, "budget_exhausted")
	// Oto is not affected.
	for i := 0; i < 4; i++ {
		want(t, open("oto", "admin-ssh"), 201, "")
	}
	// The restricted identity keeps everything that is not a budget: she
	// can still see and end her own sessions.
	me := h.Do("mila", "GET", "/v1/me", nil)
	want(t, me, 200, "")
	if org := me.Body["organisation"].(map[string]any); org["name"] != "workshop" {
		t.Errorf("organisation: %v", org)
	}

	// Rules do not change while the incident is open.
	loose := map[string]any{"reason": "too noisy", "rules": []map[string]any{{"name": "refusals-absolute", "scope": "identity", "metric": "refused", "absolute": 500, "percent": 50, "minutes": 5}}}
	want(t, h.Do("oto", "POST", "/v1/anomalies/rules", loose), 409, "incident_open")
	// Lifting and resuming need the operator and a reason.
	id := res["id"].(string)
	want(t, h.Do("mila", "POST", "/v1/anomalies/restrictions/"+id+"/lift", map[string]string{"reason": "it was me"}), 403, "")
	want(t, h.Do("oto", "POST", "/v1/anomalies/restrictions/"+id+"/lift", map[string]string{"reason": ""}), 400, "reason_required")
	want(t, h.Do("oto", "POST", "/v1/anomalies/restrictions/"+id+"/lift", map[string]string{"reason": "a misconfigured script, fixed"}), 200, "")
	want(t, open("mila", "orders-db"), 201, "")
	want(t, h.Do("oto", "POST", "/v1/anomalies/learning/resume", map[string]string{"reason": "script fixed"}), 200, "")
	if v := h.Do("ana", "GET", "/v1/anomalies", nil); v.Body["incident"].(map[string]any)["open"] == true || len(v.Body["restrictions"].([]any)) != 0 {
		t.Fatalf("after lifting and resuming: %s", v.Raw)
	}

	// A rule change: proposed by one, confirmed by another.
	wide := map[string]any{"reason": "ban them all", "rules": []map[string]any{{"name": "all", "scope": "global", "metric": "refused", "absolute": 1, "percent": 50, "minutes": 5}}}
	want(t, h.Do("oto", "POST", "/v1/anomalies/rules", wide), 422, "rules_invalid")
	prop := h.Do("oto", "POST", "/v1/anomalies/rules", loose)
	want(t, prop, 201, "")
	pid := prop.Body["id"].(string)
	want(t, h.Do("oto", "POST", "/v1/anomalies/rules/"+pid+"/confirm", nil), 403, "self_approval")
	want(t, h.Do("ana", "POST", "/v1/anomalies/rules/"+pid+"/confirm", nil), 403, "")
	want(t, h.Do("vera", "POST", "/v1/anomalies/rules/"+pid+"/confirm", nil), 200, "")
	v := h.Do("ana", "GET", "/v1/anomalies", nil)
	if rules := v.Body["rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["absolute"] != float64(500) {
		t.Fatalf("rules after confirmation: %s", v.Raw)
	}
	// The confirmed rules are in the database: another replica starts with
	// them.
	h2 := NewHarness(mem, h.Now())
	if rules := h2.Do("ana", "GET", "/v1/anomalies", nil).Body["rules"].([]any); len(rules) != 1 {
		t.Fatalf("a second replica does not see the confirmed rules: %v", rules)
	}
	// A proposal made on one replica is confirmed on the other, and the
	// first replica takes the new rules.
	stricter := map[string]any{"reason": "back to strict", "rules": []map[string]any{{"name": "refusals-absolute", "scope": "identity", "metric": "refused", "absolute": 40, "percent": 20, "minutes": 15}}}
	prop2 := h.Do("oto", "POST", "/v1/anomalies/rules", stricter)
	want(t, prop2, 201, "")
	if ps := h2.Do("ana", "GET", "/v1/anomalies", nil).Body["proposals"].([]any); len(ps) != 1 {
		t.Fatalf("the other replica does not see the proposal: %v", ps)
	}
	want(t, h2.Do("vera", "POST", "/v1/anomalies/rules/"+prop2.Body["id"].(string)+"/confirm", nil), 200, "")
	h.Server.anomalies.mu.Lock()
	h.Server.anomalies.loaded["workshop/production"] = time.Time{}
	h.Server.anomalies.mu.Unlock()
	if rules := h.Do("ana", "GET", "/v1/anomalies", nil).Body["rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["absolute"] != float64(40) {
		t.Fatalf("the first replica did not take the rules confirmed on the other: %v", rules)
	}
	// Every step is on the record, including the refused self-confirmation.
	ev := h.Do("ana", "GET", "/v1/audit?actionPrefix=anomaly.&limit=50", nil)
	seen := map[string]int{}
	for _, e := range ev.Body["events"].([]any) {
		m := e.(map[string]any)
		seen[fmt.Sprint(m["action"], "/", m["outcome"])]++
	}
	for _, k := range []string{"anomaly.finding/deny", "anomaly.restriction_lifted/ok", "anomaly.learning_resumed/ok", "anomaly.rules_proposed/ok", "anomaly.rules_confirmed/deny", "anomaly.rules_confirmed/ok"} {
		if seen[k] == 0 {
			t.Errorf("no %s on the record: %v", k, seen)
		}
	}
}

// Two replicas of the control plane on one database count together: an
// identity that spreads its probing over both is found as if it had used one,
// and the state of learning is the same on both.
func TestAnomalyCountsAreSharedBetweenReplicas(t *testing.T) {
	t.Run("memory", func(t *testing.T) { sharedCounts(t, store.NewMemory()) })
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("STIT_TEST_DATABASE_URL")
		if url == "" {
			t.Skip("STIT_TEST_DATABASE_URL is not set")
		}
		pg, drop, err := store.TempDatabase(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		defer drop()
		sharedCounts(t, pg)
	})
}

func sharedCounts(t *testing.T, mem store.Store) {
	a := NewHarness(mem, start)
	conn := a.NewInstance(connector(1))
	conn.Sync()
	if n, r := a.Release(examples.Workshop("target"), conn); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	b := NewHarness(mem, a.Now())
	want(t, a.RegisterDevice("mila"), 201, "")
	probe := func(h *Harness) {
		r := h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "admin-ssh", "purpose": "maintenance"}, h.WithProof("mila"))
		if r.Status != 403 {
			t.Fatalf("probe: %d %s", r.Status, r.Raw)
		}
	}
	// 59 refusals, alternating: neither replica alone is near the
	// threshold of 60, together they are one short.
	for i := 0; i < 59; i++ {
		if i%2 == 0 {
			probe(a)
		} else {
			probe(b)
		}
	}
	for _, h := range []*Harness{a, b} {
		if v := h.Do("ana", "GET", "/v1/anomalies", nil); len(v.Body["restrictions"].([]any)) != 0 {
			t.Fatalf("a restriction before the threshold: %s", v.Raw)
		}
	}
	// The sixtieth, on replica b.
	probe(b)
	vb := b.Do("ana", "GET", "/v1/anomalies", nil)
	va := a.Do("ana", "GET", "/v1/anomalies", nil)
	if len(vb.Body["findings"].([]any)) != 1 || len(va.Body["findings"].([]any)) != 1 || len(va.Body["restrictions"].([]any)) != 1 {
		t.Fatalf("the finding over both replicas: b=%s a=%s", vb.Raw, va.Raw)
	}
	// Further refusals in the same minute, on either replica, do not fire
	// the rule again.
	probe(a)
	probe(b)
	if ev := a.Do("ana", "GET", "/v1/audit?actionPrefix=anomaly.finding&limit=10", nil); len(ev.Body["events"].([]any)) != 1 {
		t.Fatalf("the rule fired more than once in one window: %s", ev.Raw)
	}
	// Learning stopped for both, and resumes for both.
	if va.Body["incident"].(map[string]any)["open"] != true {
		t.Fatalf("replica a does not see the incident: %s", va.Raw)
	}
	want(t, a.RegisterDevice("oto"), 201, "")
	want(t, a.Do("oto", "POST", "/v1/anomalies/learning/resume", map[string]string{"reason": "checked"}), 200, "")
	if v := b.Do("ana", "GET", "/v1/anomalies", nil); v.Body["incident"].(map[string]any)["open"] == true {
		t.Fatalf("replica b still sees the incident: %s", v.Raw)
	}
}

// The profile is learned from what all replicas counted, and a deviation is
// judged against it whichever replica sees it.
func TestAnomalyProfileIsLearnedFromEveryReplica(t *testing.T) {
	mem := store.NewMemory()
	a := NewHarness(mem, start)
	b := NewHarness(mem, a.Now())
	ctx := context.Background()
	da := a.Server.detector(ctx, "workshop", "production")
	db := b.Server.detector(ctx, "workshop", "production")
	// Seventy ordinary minutes (the rule needs sixty): 50 units on a and
	// 50 on b every minute.
	for i := 0; i < 70; i++ {
		now := a.Now().Add(time.Duration(i) * time.Minute)
		da.Observe(now, anomaly.Identity, "sava", "cost", 50)
		db.Observe(now, anomaly.Identity, "sava", "cost", 50)
	}
	// A spike seen only by b: 1,500 in one minute, fifteen times the usual
	// hundred. Neither replica's own share (50) would explain the baseline.
	now := a.Now().Add(70 * time.Minute)
	var got []anomaly.Finding
	for i := 0; i < 10; i++ {
		got = append(got, db.Observe(now.Add(time.Duration(i)*time.Second), anomaly.Identity, "sava", "cost", 150)...)
	}
	if len(got) != 1 || got[0].Rule != "cost-unusual" || got[0].Baseline < 95 || got[0].Baseline > 105 {
		t.Fatalf("findings: %+v", got)
	}
	// Replica a sees the same profile; the spike's window is not learned
	// (it is marked, and learning stopped with the incident).
	da.Observe(now.Add(time.Minute), anomaly.Identity, "sava", "cost", 100)
	f := da.Observe(now.Add(2*time.Minute), anomaly.Identity, "sava", "cost", 1500)
	if len(f) != 1 || f[0].Baseline > 105 {
		t.Fatalf("the spike was learned as normal on the other replica: %+v", f)
	}
}

// The brokers report what operations cost and gave away. Somebody who reads
// far more in a minute than ever before is noticed although every single
// read was allowed.
func TestReadingFarMoreThanUsualIsNoticed(t *testing.T) {
	h, _ := released(t)
	b := h.NewInstance(identity.Broker("stit.test", "workshop", "production", "orders-broker-1"))
	other := h.NewInstance(connector(2))
	b.Sync()
	other.Sync()
	seq := map[*FakeInstance]int64{}
	read := func(f *FakeInstance, user string, times, objects int) {
		t.Helper()
		for i := 0; i < times; i++ {
			seq[f]++
			f.Events = append(f.Events, audit.Event{Seq: seq[f], ID: fmt.Sprintf("%s-%d", f.ID.Name, seq[f]), Time: h.Now().Unix(), Type: "broker.operation", Subject: user, Reason: "ok",
				Detail: map[string]any{"operation": "order.search", "cost": 1, "objects": objects}})
		}
		want(t, f.Sync(), 200, "")
	}
	restricted := func() []any {
		return h.Do("ana", "GET", "/v1/anomalies", nil).Body["restrictions"].([]any)
	}
	for i := 0; i < 65; i++ {
		read(b, "sava", 2, 5)
		read(b, "lena", 1, 5)
		h.Advance(time.Minute)
	}
	// Only a broker's word counts: a connector knows nothing of operations.
	read(other, "lena", 20, 100)
	if r := restricted(); len(r) != 0 {
		t.Fatalf("restricted without a reason: %v", r)
	}
	read(b, "sava", 20, 25)
	r := restricted()
	if len(r) != 1 || r[0].(map[string]any)["key"] != "sava" || r[0].(map[string]any)["percent"] != float64(25) {
		t.Fatalf("500 records in a minute instead of 10: %v", r)
	}
}
