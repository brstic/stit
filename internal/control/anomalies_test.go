package control

import (
	"fmt"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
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
	want(t, h.Do("mila", "GET", "/v1/me", nil), 200, "")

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
