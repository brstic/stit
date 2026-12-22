package lab

import (
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/identity"
)

func weakPolicy(t *testing.T) []byte {
	t.Helper()
	src := string(examples.Workshop("target"))
	for from, to := range map[string]string{
		"name: shop-web}\nspec:\n":  "name: shop-web}\nspec:\n  onWeakIsolation: revoke\n",
		"name: orders-db}\nspec:\n": "name: orders-db}\nspec:\n  workload: shop-web\n",
	} {
		if strings.Count(src, from) != 1 {
			t.Fatalf("the example has changed: %q", from)
		}
		src = strings.Replace(src, from, to, 1)
	}
	return []byte(src)
}

// §10.3, "agent reports a weaker profile": the application loses what it
// holds, its services are closed, and only people open them again.
func TestAWeakSandboxCostsTheApplicationItsRights(t *testing.T) {
	b := businessWith(t, weakPolicy(t), BusinessOptions{})
	h := b.H
	h.RegisterDevice("mila")
	open := func() control.Result {
		return h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	}
	if r := open(); r.Status != 201 {
		t.Fatalf("session: %d %s", r.Status, r.Raw)
	}
	held := b.Authorize(readOrder("c-77", "o-1001"))
	if held.Grant == "" {
		t.Fatalf("%s", held.Result.Raw)
	}
	report := func(site, workload string, passed bool) {
		t.Helper()
		agent := h.NewInstance(identity.Agent(TrustDomain, Tenant, Environment, site, "agent-"+site))
		agent.Sync()
		agent.Evidence = []control.ProbeEvidence{{Workload: workload, Profile: "isolated", CollectedAt: h.Now().Unix(), Active: passed, Passed: passed}}
		agent.Sync()
		if err := b.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	works := func(when string) {
		t.Helper()
		if r := b.Do(readOrder("c-77", "o-1001")); r.Status != 200 {
			t.Fatalf("%s: %d %s", when, r.Status, r.Raw)
		}
	}
	report("belgrade-dc", "shop-web", true)
	works("after a good report")
	report("belgrade-dc", "orders-api", false)
	works("another application's report, without the reaction in its policy")
	report("elsewhere", "shop-web", false)
	works("the report of an agent at another site")

	report("belgrade-dc", "shop-web", false)
	// The grant issued before is worth nothing at the broker, and there is no
	// new one.
	if r := b.Execute(b.Replica(held.Audience, 0), readOrder("c-77", "o-1001"), held); r.Status != 403 || r.Code != "workload_revoked" {
		t.Errorf("the broker still serves it: %d %s", r.Status, r.Raw)
	}
	if a := b.Authorize(readOrder("c-77", "o-1001")); a.Result.Status != 403 || a.Result.Code() != "workload_revoked" {
		t.Errorf("the control plane still serves it: %d %s", a.Result.Status, a.Result.Raw)
	}
	// Others are not touched.
	if a := b.Authorize(revoke("lena", "p-501", "revoke", "x")); a.Result.Code() == "workload_revoked" {
		t.Error("another application lost its rights")
	}
	if r := open(); r.Code() != "service_frozen" {
		t.Errorf("the service is still open: %d %s", r.Status, r.Raw)
	}
	active := h.Do("oto", "GET", "/v1/sessions?state=active", nil)
	if n := len(active.Body["sessions"].([]any)); n != 0 {
		t.Errorf("%d sessions still active", n)
	}
	incidents := h.Do("oto", "GET", "/v1/incidents", nil)
	list := incidents.Body["incidents"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["workload"] != "shop-web" {
		t.Fatalf("%s", incidents.Raw)
	}
	id := list[0].(map[string]any)["id"].(string)

	// A person decides; the next bad report does not overrule them, and it
	// opens no second incident.
	if r := h.Do("oto", "POST", "/v1/incidents/"+id+"/contain", map[string]any{"action": "unfreeze-service", "service": "orders-db", "reason": "looked at it"}); r.Status != 202 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	report("belgrade-dc", "shop-web", false)
	if r := open(); r.Status != 201 {
		t.Errorf("frozen again: %d %s", r.Status, r.Raw)
	}
	if n := len(h.Do("oto", "GET", "/v1/incidents", nil).Body["incidents"].([]any)); n != 1 {
		t.Errorf("%d incidents", n)
	}
}

// People can do the same without an agent.
func TestAPersonRevokesAnApplication(t *testing.T) {
	b := business(t, BusinessOptions{})
	path := "/v1/workloads/shop-web/revoke"
	if r := b.H.Do("ana", "POST", path, map[string]any{"reason": "x"}); r.Status != 403 {
		t.Errorf("an auditor: %d %s", r.Status, r.Raw)
	}
	if r := b.H.Do("oto", "POST", "/v1/workloads/nothing/revoke", map[string]any{"reason": "x"}); r.Status != 404 {
		t.Errorf("an unknown application: %d %s", r.Status, r.Raw)
	}
	if r := b.H.Do("oto", "POST", path, map[string]any{"reason": "taken over"}); r.Status != 202 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	if r := b.Do(readOrder("c-77", "o-1001")); r.Code != "workload_revoked" {
		t.Errorf("%d %s", r.Status, r.Raw)
	}
}
