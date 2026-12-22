package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

var start = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func connector(n int) identity.ID {
	return identity.Connector("stit.test", "workshop", "production", "belgrade-dc", fmt.Sprintf("connector-%d", n))
}

func want(t *testing.T, r Result, status int, code string) {
	t.Helper()
	if r.Status != status || (code != "" && r.Code() != code) {
		t.Fatalf("got %d %q, want %d %q: %s", r.Status, r.Code(), status, code, r.Raw)
	}
}

func released(t *testing.T) (*Harness, *FakeInstance) {
	t.Helper()
	h := NewHarness(nil, start)
	c := h.NewInstance(connector(1))
	c.Sync()
	if n, r := h.Release(examples.Workshop("target"), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if c.Manifest == nil {
		t.Fatal("the connector has no bundle after the release")
	}
	return h, c
}

func TestPolicyLifecycle(t *testing.T) {
	h := NewHarness(nil, start)
	src := examples.Workshop("target")

	// Validation reports problems and stores nothing.
	r := h.Do("olga", "POST", "/v1/policies/validate", map[string]any{"source": string(examples.Workshop("before"))})
	want(t, r, 200, "")
	if r.Body["valid"] != true || len(r.Body["issues"].([]any)) == 0 {
		t.Fatalf("the before state should be valid with warnings: %s", r.Raw)
	}
	bad := strings.Replace(string(src), "onDependencyFailure: deny", "onDependencyFailure: allow", 1)
	r = h.Do("olga", "POST", "/v1/policies/validate", map[string]any{"source": bad})
	if r.Body["valid"] != false || !strings.Contains(string(r.Raw), "forbidden_fail_open") {
		t.Fatalf("fail-open not reported: %s", r.Raw)
	}
	want(t, h.Do("olga", "POST", "/v1/policies", map[string]any{"source": bad}), 422, "policy_invalid")

	// Only a service owner proposes; proposing grants nothing.
	want(t, h.Do("oto", "POST", "/v1/policies", map[string]any{"source": string(src)}), 403, "forbidden")
	number, hash, r := h.Propose(src)
	want(t, r, 201, "")
	if again, _, r2 := h.Propose(src); again != number || r2.Status != 200 {
		t.Fatalf("the same content created a second revision: %s", r2.Raw)
	}
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila")), 403, "no_matching_policy")

	// Releasing needs an approval by somebody else, for exactly this hash.
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number}), 409, "approval_required")
	want(t, h.Do("oto", "POST", "/v1/policies/"+itoa(number)+"/approvals", map[string]any{"hash": hash}), 403, "forbidden")
	want(t, h.Do("vera", "POST", "/v1/policies/"+itoa(number)+"/approvals", map[string]any{"hash": "sha256:something-else"}), 409, "hash_mismatch")
	// A person holding both roles still cannot approve their own proposal.
	own := h.Do("dual", "POST", "/v1/policies", map[string]any{"source": string(src) + "\n# variant\n---\napiVersion: stit/v1\nkind: MandatoryDeny\nmetadata: {tenant: workshop, environment: production, name: extra}\nspec: {operations: [\"x.y\"], reason: r}\n"})
	want(t, own, 201, "")
	want(t, h.Do("dual", "POST", "/v1/policies/"+itoa(int64(own.Body["number"].(float64)))+"/approvals", map[string]any{"hash": own.Body["hash"]}), 403, "self_approval")
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": int64(own.Body["number"].(float64))}), 409, "approval_required")

	want(t, h.Approve("vera", number, hash), 201, "")
	want(t, h.Approve("vera", number, hash), 409, "already_approved")

	// Privileged changes need a passkey and a recent sign-in.
	want(t, h.Do("pera", "POST", "/v1/releases", map[string]any{"revision": number}), 403, "strong_authentication_required")
	stale := *h.Tokens["token-oto"]
	stale.AuthTime = start.Add(-2 * time.Hour)
	h.Tokens["token-oto-stale"] = &stale
	want(t, h.Do("oto-stale", "POST", "/v1/releases", map[string]any{"revision": number}), 403, "fresh_authentication_required")

	// The operator states which revision they believe is active.
	wrong := int64(7)
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "expectedStable": wrong}), 412, "stale_revision")
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": "sha256:x"}), 409, "hash_mismatch")
	zero := int64(0)
	rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash, "expectedStable": zero})
	want(t, rel, 202, "")
	// With no instances there is nothing to canary: the release completes.
	got := h.Do("ana", "GET", "/v1/releases/"+rel.Body["id"].(string), nil)
	if got.Body["release"].(map[string]any)["state"] != StateCompleted {
		t.Fatalf("release state: %s", got.Raw)
	}
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number}), 409, "already_active")

	revs := h.Do("ana", "GET", "/v1/policies", nil)
	states := map[float64]string{}
	for _, x := range revs.Body["revisions"].([]any) {
		m := x.(map[string]any)
		states[m["number"].(float64)] = m["state"].(string)
	}
	if states[float64(number)] != "active" {
		t.Fatalf("revision states: %v", states)
	}
	one := h.Do("ana", "GET", "/v1/policies/"+itoa(number), nil)
	if one.Body["source"] != string(src) || len(one.Body["approvals"].([]any)) != 1 {
		t.Fatalf("revision detail: %.200s", one.Raw)
	}

	svcs := h.Do("ana", "GET", "/v1/services", nil)
	if len(svcs.Body["services"].([]any)) != 5 {
		t.Fatalf("services: %s", svcs.Raw)
	}
	page := h.Do("ana", "GET", "/v1/services?limit=2", nil)
	if len(page.Body["services"].([]any)) != 2 || page.Body["next"] == nil {
		t.Fatalf("paging: %s", page.Raw)
	}
	rest := h.Do("ana", "GET", "/v1/services?limit=10&cursor="+page.Body["next"].(string), nil)
	if len(rest.Body["services"].([]any)) != 3 {
		t.Fatalf("second page: %s", rest.Raw)
	}
	want(t, h.Do("mila", "GET", "/v1/services", nil), 403, "forbidden")
}

func TestStagedRolloutHaltsOnRejection(t *testing.T) {
	h := NewHarness(nil, start)
	var fleet []*FakeInstance
	for i := 0; i < 20; i++ {
		f := h.NewInstance(connector(i))
		f.Sync()
		fleet = append(fleet, f)
	}
	if n, r := h.Release(examples.Workshop("target"), fleet...); n == 0 {
		t.Fatalf("first release: %s", r.Raw)
	}
	for _, f := range fleet {
		if f.Manifest == nil || len(f.Manifest.Content) == 0 {
			t.Fatalf("%s has no bundle", f.ID.Name)
		}
	}
	first := fleet[0].State.Revision

	// A second revision goes out in stages.
	v2 := strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 1800\n  budgets: {sessionsPerPrincipalPerHour: 6", "maxSessionSeconds: 1200\n  budgets: {sessionsPerPrincipalPerHour: 6", 1)
	number, hash, r := h.Propose([]byte(v2))
	want(t, r, 201, "")
	want(t, h.Approve("vera", number, hash), 201, "")
	rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
	want(t, rel, 202, "")
	id := rel.Body["id"].(string)
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number}), 409, "release_in_progress")

	policyOf := func(f *FakeInstance) string {
		var c struct {
			Policy PolicyRef `json:"policy"`
		}
		json.Unmarshal(f.Manifest.Content, &c)
		return c.Policy.Hash
	}
	count := func() int {
		n := 0
		for _, f := range fleet {
			if policyOf(f) == hash {
				n++
			}
		}
		return n
	}
	syncAll := func() {
		for _, f := range fleet {
			f.Sync()
		}
	}
	syncAll()
	if n := count(); n != 1 {
		t.Fatalf("5%% of 20 instances is 1, %d received the candidate", n)
	}
	view := h.Do("ana", "GET", "/v1/releases/"+id, nil)
	if view.Body["percent"].(float64) != 5 {
		t.Fatalf("stage: %s", view.Raw)
	}
	syncAll() // the canary confirms; the rollout advances
	syncAll()
	if n := count(); n != 5 {
		t.Fatalf("25%% of 20 instances is 5, %d received the candidate", n)
	}

	// One instance of the next stage refuses the bundle: the rollout halts
	// and nobody else receives the candidate.
	hadCandidate := map[string]bool{}
	for _, f := range fleet {
		if policyOf(f) != hash {
			f.Refuse = true
		} else {
			hadCandidate[f.ID.Name] = true
		}
	}
	syncAll()
	syncAll()
	syncAll()
	view = h.Do("ana", "GET", "/v1/releases/"+id, nil)
	relView := view.Body["release"].(map[string]any)
	if relView["state"] != StateHalted || !strings.Contains(relView["reason"].(string), "rejected the bundle") {
		t.Fatalf("not halted: %s", view.Raw)
	}
	// Everybody converges back to the previous policy, as a new revision.
	for _, f := range fleet {
		f.Refuse = false
	}
	syncAll()
	syncAll()
	if n := count(); n != 0 {
		t.Fatalf("%d instances still run the halted candidate", n)
	}
	for _, f := range fleet {
		if hadCandidate[f.ID.Name] && f.State.Revision <= first+1 {
			t.Fatalf("%s went back to an old revision number instead of forward (%d)", f.ID.Name, f.State.Revision)
		}
	}
	revs := h.Do("ana", "GET", "/v1/policies", nil)
	for _, x := range revs.Body["revisions"].([]any) {
		m := x.(map[string]any)
		if m["number"].(float64) == float64(number) && m["state"] == "active" {
			t.Fatal("the halted revision is shown as active")
		}
	}
	evs := h.Do("ana", "GET", "/v1/audit?action=release.halt", nil)
	if len(evs.Body["events"].([]any)) != 1 {
		t.Fatalf("halt not on the record: %s", evs.Raw)
	}
}

func TestRolloutHaltsWhenCanaryGoesSilent(t *testing.T) {
	h := NewHarness(nil, start)
	var fleet []*FakeInstance
	for i := 0; i < 10; i++ {
		f := h.NewInstance(connector(i))
		f.Sync()
		fleet = append(fleet, f)
	}
	h.Release(examples.Workshop("target"), fleet...)
	v2 := strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 3000", 1)
	number, hash, _ := h.Propose([]byte(v2))
	h.Approve("vera", number, hash)
	rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
	want(t, rel, 202, "")
	for _, f := range fleet {
		f.Sync()
	}
	// The canary received the candidate and is never heard from again; the
	// rest of the fleet keeps reporting.
	var canary *FakeInstance
	for _, f := range fleet {
		var c struct {
			Policy PolicyRef `json:"policy"`
		}
		json.Unmarshal(f.Manifest.Content, &c)
		if c.Policy.Hash == hash {
			canary = f
		}
	}
	if canary == nil {
		t.Fatal("no canary")
	}
	for i := 0; i < 4; i++ {
		h.Advance(20 * time.Second)
		for _, f := range fleet {
			if f != canary {
				f.Sync()
			}
		}
	}
	view := h.Do("ana", "GET", "/v1/releases/"+rel.Body["id"].(string), nil)
	relView := view.Body["release"].(map[string]any)
	if relView["state"] != StateHalted || !strings.Contains(relView["reason"].(string), "stopped reporting") {
		t.Fatalf("silent canary did not halt the rollout: %s", view.Raw)
	}
	for _, f := range fleet {
		if f == canary {
			continue
		}
		var c struct {
			Policy PolicyRef `json:"policy"`
		}
		json.Unmarshal(f.Manifest.Content, &c)
		if c.Policy.Hash == hash {
			t.Fatalf("%s received the candidate after the canary went silent", f.ID.Name)
		}
	}
}

func TestReleaseThatBreaksManagementIsRefused(t *testing.T) {
	h, _ := released(t)
	want(t, h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []map[string]string{{"service": "admin-ssh", "principal": "group:ops"}}}), 428, "precondition_required")
	want(t, h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []map[string]string{{"service": "admin-ssh", "principal": "group:ops"}}}, Header("If-None-Match", "*")), 200, "")
	locked := strings.Replace(string(examples.Workshop("target")), `principals: ["group:ops", "agent:backup-bot"]`, `principals: ["agent:backup-bot"]`, 1)
	number, hash, r := h.Propose([]byte(locked))
	want(t, r, 201, "")
	want(t, h.Approve("vera", number, hash), 201, "")

	sim := h.Do("oto", "POST", "/v1/simulations", map[string]any{"revision": number})
	want(t, sim, 200, "")
	rep := sim.Body["report"].(map[string]any)
	if len(rep["breaksManagement"].([]any)) != 1 {
		t.Fatalf("simulation did not flag the lock-out: %s", sim.Raw)
	}
	rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
	want(t, rel, 422, "release_breaks_management")
	if evs := h.Do("ana", "GET", "/v1/audit?action=release.refuse", nil); len(evs.Body["events"].([]any)) != 1 {
		t.Fatalf("refusal not on the record: %s", evs.Raw)
	}
	// The invariant itself is protected by If-Match.
	want(t, h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []any{}}, Header("If-Match", `"99"`)), 412, "precondition_failed")
	want(t, h.Do("oto", "PUT", "/v1/management", map[string]any{"invariants": []any{}}, Header("If-Match", `"1"`)), 403, "forbidden")
}

// What nobody else may be given is declared outside the policy: a revision
// that gives it is refused even when it was approved.
func TestReleaseThatExceedsTheLimitsIsRefused(t *testing.T) {
	h, _ := released(t)
	limits := []map[string]any{
		{"service": "orders-db", "only": []string{"group:dba", "workload:orders-api"}},
		{"operation": "order.refund", "only": []string{"role:support"}},
	}
	want(t, h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []any{}, "limits": limits}, Header("If-None-Match", "*")), 200, "")
	for name, bad := range map[string]any{
		"both":      map[string]any{"service": "a", "operation": "b", "only": []string{"group:dba"}},
		"neither":   map[string]any{"only": []string{"group:dba"}},
		"principal": map[string]any{"service": "a", "only": []string{"everybody?"}},
	} {
		if r := h.Do("vera", "PUT", "/v1/management", map[string]any{"limits": []any{bad}}, Header("If-Match", `"1"`)); r.Status != 400 || r.Code() != "invalid_limit" {
			t.Errorf("%s: %d %s", name, r.Status, r.Raw)
		}
	}
	// Without the policy's own tests, which would refuse the second one first:
	// whoever writes the policy also writes those, but not the limits.
	src, _, ok := strings.Cut(string(examples.Workshop("target")), "# What the documents above must decide.")
	if !ok {
		t.Fatal("the example changed")
	}
	for _, c := range []struct{ name, src, want string }{
		{"a person", src + "\n---\napiVersion: stit/v1\nkind: AccessPolicy\nmetadata: {tenant: workshop, environment: production, name: orders-db-everyone}\nspec: {service: orders-db, principals: [\"group:ops\"], purposes: [maintenance], maxSessionSeconds: 600, requireDevice: true, onDependencyFailure: deny}\n", "group:ops would be given service orders-db"},
		{"a workload", strings.Replace(src, "    - {service: license-broker, purpose: \"licence issuance\"}", "    - {service: license-broker, purpose: \"licence issuance\"}\n    - {service: orders-db}", 1), "workload:shop-web would be given service orders-db"},
	} {
		t.Run(c.name, func(t *testing.T) {
			number, hash, r := h.Propose([]byte(c.src))
			want(t, r, 201, "")
			want(t, h.Approve("vera", number, hash), 201, "")
			sim := h.Do("oto", "POST", "/v1/simulations", map[string]any{"revision": number})
			if got := fmt.Sprint(sim.Body["report"].(map[string]any)["exceedsLimits"]); !strings.Contains(got, c.want) {
				t.Fatalf("simulation: %s", got)
			}
			rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
			want(t, rel, 422, "release_exceeds_limits")
			if !strings.Contains(string(rel.Raw), c.want) {
				t.Fatalf("%s", rel.Raw)
			}
		})
	}
	// A client that does not know the limits does not remove them.
	want(t, h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []any{}}, Header("If-Match", `"1"`)), 200, "")
	if got := h.Do("vera", "GET", "/v1/management", nil); len(got.Body["limits"].([]any)) != 2 {
		t.Fatalf("limits lost: %s", got.Raw)
	}
}

// A grant key that may have leaked: another one takes over, then everything
// the first one signed is void, and what the second signs is not.
func TestReplacingAGrantKey(t *testing.T) {
	h, _ := released(t)
	list := revocation.NewList()
	old, next := h.Server.Keys.Grant, keys.FromSeed(keys.Grant, 77)
	h.Trust.Grant[next.ID] = b64(next.Public())
	v := verifier(t, h, "connector:zone-a", list)
	want(t, h.RegisterDevice("mila"), 201, "")
	open := func() string {
		r := h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
		want(t, r, 201, "")
		v.Audience = r.Body["audience"].(string)
		return r.Body["grant"].(string)
	}
	check := func(g string) error {
		proof, err := grant.Prove(g, v.Audience, h.Devices["mila"], h.Now())
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(context.Background(), g, proof, grant.Expect{})
		return err
	}
	before := open()
	if err := check(before); err != nil {
		t.Fatal(err)
	}
	revoke := func(kid string, body map[string]any) Result {
		return h.Do("oto", "POST", "/v1/keys/"+kid+"/revoke", body)
	}
	want(t, revoke(old.ID, map[string]any{"reason": "leak"}), 409, "key_in_use")
	want(t, revoke(h.Server.Keys.Lease.ID, map[string]any{}), 400, "not_a_grant_key")
	want(t, revoke("a%20b", map[string]any{}), 400, "invalid_key_id")
	want(t, h.Do("ana", "POST", "/v1/keys/"+old.ID+"/revoke", map[string]any{}), 403, "forbidden")

	h.Server.Keys.Grant = next
	after := open()
	want(t, revoke(old.ID, map[string]any{"reason": "leak"}), 202, "")
	h.Store.Tx(context.Background(), "workshop", func(tx store.Tx) error {
		set, err := tx.Revocations("production")
		list.Merge(set)
		return err
	})
	if err := check(before); grant.ReasonOf(err) != grant.ReasonRevoked {
		t.Fatalf("a grant of the revoked key: %v", err)
	}
	if err := check(after); err != nil {
		t.Fatalf("a grant of the new key: %v", err)
	}
}

// A clock that is off is seen, once, and seen to be right again.
func TestClockSkewIsReported(t *testing.T) {
	h := NewHarness(nil, start)
	f := h.NewInstance(connector(1))
	health := func() any {
		return h.Do("ana", "GET", "/v1/instances", nil).Body["instances"].([]any)[0].(map[string]any)["health"]
	}
	for _, c := range []struct {
		offset time.Duration
		off    bool
	}{{0, false}, {5 * time.Second, false}, {-40 * time.Second, true}, {-41 * time.Second, true}, {time.Second, false}} {
		f.ClockOffset = c.offset
		f.Sync()
		if got := health(); (got == "clock-skew") != c.off {
			t.Errorf("%v: %v", c.offset, got)
		}
	}
	evs := h.Do("ana", "GET", "/v1/audit?action=instance.clock", nil).Body["events"].([]any)
	if len(evs) != 2 {
		t.Fatalf("%d records, want one when it went off and one when it came back", len(evs))
	}
}

func verifier(t *testing.T, h *Harness, audience string, list *revocation.List) *grant.Verifier {
	t.Helper()
	trusted, err := h.Trust.GrantKeys()
	if err != nil {
		t.Fatal(err)
	}
	return &grant.Verifier{Audience: audience, Trusted: trusted, Replay: grant.NewMemoryReplay(), Revocations: list, Clock: h.Now}
}

func TestSessionsAndRevocation(t *testing.T) {
	h, c := released(t)
	open := func(user, service, purpose string) Result {
		return h.Do(user, "POST", "/v1/sessions", map[string]any{"service": service, "purpose": purpose}, h.WithProof(user))
	}
	// No proof of the client key, an unregistered device, the wrong purpose.
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}), 401, "proof_missing")
	want(t, open("mila", "orders-db", "maintenance"), 403, "device_not_verified")
	// Registering a device needs a passkey sign-in that just happened.
	want(t, h.RegisterDevice("kosta"), 403, "strong_authentication_required")
	want(t, h.RegisterDevice("mila"), 201, "")
	want(t, open("mila", "orders-db", "curiosity"), 403, "purpose_not_allowed")
	// A service that does not exist and one the caller has no rule for look
	// the same.
	a, b := open("mila", "no-such-service", "maintenance"), open("mila", "admin-ssh", "maintenance")
	if a.Status != 403 || a.Code() != b.Code() {
		t.Fatalf("existence leak: %q vs %q", a.Code(), b.Code())
	}
	// A contractor in the dba group is stopped by the prohibition.
	h.Tokens["token-kosta"].AMR = []string{"hwk"}
	want(t, h.RegisterDevice("kosta"), 201, "")
	want(t, open("kosta", "orders-db", "maintenance"), 403, "mandatory_deny")

	s := open("mila", "orders-db", "maintenance")
	want(t, s, 201, "")
	compact := s.Body["grant"].(string)
	sess := s.Body["session"].(map[string]any)
	list := revocation.NewList()
	v := verifier(t, h, "connector:belgrade-dc", list)
	proof, _ := grant.Prove(compact, "connector:belgrade-dc", h.Devices["mila"], h.Now())
	claims, err := v.Verify(context.Background(), compact, proof, grant.Expect{Tenant: "workshop", Service: "orders-db", Operation: "connect"})
	if err != nil {
		t.Fatalf("the connector would refuse the grant: %v", err)
	}
	if claims.Session != sess["id"] || !claims.Critical || claims.Subject != "mila" || claims.Expires-claims.IssuedAt != 1800 {
		t.Fatalf("claims: %+v", claims)
	}
	// Somebody who copied the grant but not the device key gets nowhere.
	stolen, _ := grant.Prove(compact, "connector:belgrade-dc", h.Devices["kosta"], h.Now())
	if _, err := v.Verify(context.Background(), compact, stolen, grant.Expect{}); grant.ReasonOf(err) != grant.ReasonProofKey {
		t.Fatalf("stolen grant: %v", err)
	}

	// Per-principal session budget (6 an hour).
	for i := 0; i < 5; i++ {
		want(t, open("mila", "orders-db", "maintenance"), 201, "")
	}
	over := open("mila", "orders-db", "maintenance")
	want(t, over, 429, "budget_exhausted")
	if over.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After on a budget denial")
	}

	// Revocation: the user's own session, then confirmation by the instance.
	id := sess["id"].(string)
	want(t, h.Do("luka", "POST", "/v1/sessions/"+id+"/revoke", map[string]any{"reason": "x"}), 404, "not_found")
	rv := h.Do("oto", "POST", "/v1/sessions/"+id+"/revoke", map[string]any{"reason": "laptop lost", "incident": "inc-1"})
	want(t, rv, 202, "")
	st := h.Do("oto", "GET", "/v1/revocations", nil)
	if st.Body["complete"] != false || len(st.Body["pending"].([]any)) != 1 {
		t.Fatalf("revocation shown as complete before any instance confirmed: %s", st.Raw)
	}
	c.Sync()
	root, _ := h.Trust.RevocationRoot()
	env, err := parseEnvelope(c.Last.Revocations)
	if err != nil {
		t.Fatalf("no revocation notice: %v", err)
	}
	notice, err := revocation.OpenNotice(env, root, "workshop", "production")
	if err != nil {
		t.Fatal(err)
	}
	list.Merge(notice.Set)
	proof2, _ := grant.Prove(compact, "connector:belgrade-dc", h.Devices["mila"], h.Now())
	if _, err := v.Verify(context.Background(), compact, proof2, grant.Expect{}); grant.ReasonOf(err) != grant.ReasonRevoked {
		t.Fatalf("revoked session still accepted: %v", err)
	}
	c.Sync()
	st = h.Do("oto", "GET", "/v1/revocations", nil)
	if st.Body["complete"] != true {
		t.Fatalf("instance confirmation not visible: %s", st.Raw)
	}
	mine := h.Do("mila", "GET", "/v1/sessions?state=revoked", nil)
	if len(mine.Body["sessions"].([]any)) != 1 {
		t.Fatalf("sessions: %s", mine.Raw)
	}
	if other := h.Do("luka", "GET", "/v1/sessions", nil); len(other.Body["sessions"].([]any)) != 0 {
		t.Fatal("a user sees other people's sessions")
	}
	// Cutting off a subject revokes everything issued to them so far.
	want(t, h.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]any{"reason": "account takeover"}), 202, "")
}

func TestRevocationWakesWaitingInstances(t *testing.T) {
	h, c := released(t)
	c.Sync()
	done := make(chan Result, 1)
	begin := time.Now()
	go func() {
		req := SyncRequest{Instance: c.ID.Name, Kind: c.ID.Role, Version: "1.0.0", Revision: c.State.Revision, BundleHash: c.State.Hash, RevocationEpoch: c.Epoch, Wait: 20}
		done <- h.AsPeer(c.ID, "POST", "/agent/v1/sync", req)
	}()
	time.Sleep(150 * time.Millisecond)
	select {
	case r := <-done:
		t.Fatalf("the long poll returned with nothing to say: %s", r.Raw)
	default:
	}
	want(t, h.Do("oto", "POST", "/v1/subjects/mallory/revoke", map[string]any{"reason": "test"}), 202, "")
	select {
	case r := <-done:
		var resp SyncResponse
		r.Into(&resp)
		if string(resp.Revocations) == "null" || resp.Lease == "" {
			t.Fatalf("woken without a notice: %s", r.Raw)
		}
		if d := time.Since(begin); d > 3*time.Second {
			t.Fatalf("revocation took %v to reach a waiting instance", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting instance was not woken by the revocation")
	}
}

func TestInstanceIdentityComesFromTheCertificate(t *testing.T) {
	h, c := released(t)
	// Claiming another instance's name in the body.
	r := h.AsPeer(c.ID, "POST", "/agent/v1/sync", SyncRequest{Instance: "connector-9"})
	want(t, r, 403, "instance_mismatch")
	// No certificate, a workload certificate, another trust domain.
	want(t, h.call(h.Instance, "POST", "/agent/v1/sync", SyncRequest{Instance: "connector-1"}), 401, "identity_required")
	want(t, h.AsPeer(identity.Workload("stit.test", "workshop", "production", "shop-web"), "POST", "/agent/v1/sync", SyncRequest{Instance: "shop-web"}), 403, "role_not_allowed")
	foreign := c.ID
	foreign.TrustDomain = "evil.test"
	want(t, h.AsPeer(foreign, "POST", "/agent/v1/sync", SyncRequest{Instance: c.ID.Name}), 401, "identity_required")
	// The same name from another site is not the same instance.
	moved := identity.Connector("stit.test", "workshop", "production", "other-site", "connector-1")
	want(t, h.AsPeer(moved, "POST", "/agent/v1/sync", SyncRequest{Instance: "connector-1"}), 403, "instance_mismatch")
	// A site only receives its own services, and never the policy source.
	var content struct {
		Source   string `json:"source"`
		Services []struct {
			Name, Site string
		} `json:"services"`
	}
	json.Unmarshal(c.Manifest.Content, &content)
	if content.Source != "" || len(content.Services) != 4 {
		t.Fatalf("site content: source %d bytes, %d services", len(content.Source), len(content.Services))
	}
	// An edge instance gets the source it has to evaluate.
	gw := h.NewInstance(identity.Gateway("stit.test", "workshop", "production", "edge-1"))
	gw.Sync()
	gw.Sync()
	json.Unmarshal(gw.Manifest.Content, &content)
	if content.Source == "" || gw.Manifest.Target != "edge" {
		t.Fatalf("edge content: %+v", gw.Manifest)
	}
	// An instance restored from an old backup reports an old revision: it
	// gets a new bundle with the current revocations.
	h.Do("oto", "POST", "/v1/subjects/mallory/revoke", map[string]any{"reason": "test"})
	old := h.NewInstance(c.ID)
	old.Sync()
	if old.Manifest == nil || old.Manifest.Revision <= c.State.Revision || old.Manifest.Revocations.Epoch != 1 {
		t.Fatalf("restored instance: %+v", old.Manifest)
	}
}

func TestEventGapsAreRecorded(t *testing.T) {
	h, c := released(t)
	ev := func(seq int64, typ string) audit.Event {
		return audit.Event{Seq: seq, ID: fmt.Sprintf("%032d", seq), Time: h.Now().Unix(), Type: typ, Tenant: "workshop", Service: "orders-db", Subject: "mila"}
	}
	c.Events = []audit.Event{ev(1, "flow.open"), ev(2, "flow.close")}
	c.Sync()
	if len(c.Events) != 0 {
		t.Fatal("acknowledged events were kept")
	}
	// Events 3 and 4 are lost; 5 arrives.
	c.Events = []audit.Event{ev(2, "flow.close"), ev(5, "flow.deny")}
	c.Sync()
	gaps := h.Do("ana", "GET", "/v1/audit?action=audit.gap", nil)
	if n := len(gaps.Body["events"].([]any)); n != 1 {
		t.Fatalf("%d gap events: %s", n, gaps.Raw)
	}
	if !strings.Contains(string(gaps.Raw), `"from":3`) || !strings.Contains(string(gaps.Raw), `"to":4`) {
		t.Fatalf("gap range: %s", gaps.Raw)
	}
	flows := h.Do("ana", "GET", "/v1/audit?source=connector-1&actionPrefix=flow.&order=asc", nil)
	if n := len(flows.Body["events"].([]any)); n != 3 {
		t.Fatalf("%d flow events (a duplicate was stored or one was lost): %s", n, flows.Raw)
	}
	insts := h.Do("ana", "GET", "/v1/instances", nil)
	if !strings.Contains(string(insts.Raw), `"eventGaps":1`) {
		t.Fatalf("instances: %s", insts.Raw)
	}
}

func parseEnvelope(raw json.RawMessage) (*revocationEnvelope, error) {
	return parseDSSE(raw)
}

func TestAuthorizeOperation(t *testing.T) {
	h, _ := released(t)
	shop := identity.Workload("stit.test", "workshop", "production", "shop-web")
	app := keys.FromSeed("app", 50)
	jwk, _ := json.Marshal(jose.NewJWK(app.Public()))
	body := func(token, typ, id string) map[string]any {
		return map[string]any{"subjectToken": token, "resource": map[string]string{"type": typ, "id": id}, "intent": "intent-1",
			"params": map[string]any{"purchase": id, "product": "stage-2", "customer": "c-77"}, "jwk": json.RawMessage(jwk)}
	}
	r := h.AsPeer(shop, "POST", "/v1/operations/license.issue/authorize", body("token-c-77", "purchase", "p-1"))
	want(t, r, 200, "")
	var resp AuthorizeResponse
	r.Into(&resp)
	v := verifier(t, h, "license-broker", nil)
	proof, _ := grant.Prove(resp.Grant, "license-broker", app.Private, h.Now())
	c, err := v.Verify(context.Background(), resp.Grant, proof, grant.Expect{Tenant: "workshop", Service: "shop-web", Operation: "license.issue", Resource: "p-1"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy != "issue-license" || c.Intent != "intent-1" || c.ParamsHash == "" || c.MaxUses != 1 || c.Expires-c.IssuedAt != 30 || len(c.Roles) != 1 {
		t.Fatalf("claims: %+v", c)
	}
	// The grant is for exactly these parameters.
	if _, err := v.Inspect(resp.Grant, grant.Expect{ParamsHash: "something-else"}); grant.ReasonOf(err) != grant.ReasonMismatch {
		t.Fatalf("parameters not bound: %v", err)
	}
	// Single use.
	proof2, _ := grant.Prove(resp.Grant, "license-broker", app.Private, h.Now())
	if _, err := v.Verify(context.Background(), resp.Grant, proof2, grant.Expect{}); grant.ReasonOf(err) != grant.ReasonExhausted {
		t.Fatalf("second use: %v", err)
	}

	// No rule for this workload, a prohibited operation, no user, a user of
	// another organisation, a caller that is not a workload.
	orders := identity.Workload("stit.test", "workshop", "production", "orders-api")
	want(t, h.AsPeer(orders, "POST", "/v1/operations/license.issue/authorize", body("token-c-77", "purchase", "p-1")), 403, "no_matching_policy")
	want(t, h.AsPeer(shop, "POST", "/v1/operations/license.export_all/authorize", body("token-c-77", "purchase", "p-1")), 403, "mandatory_deny")
	want(t, h.AsPeer(shop, "POST", "/v1/operations/license.issue/authorize", body("", "purchase", "p-1")), 403, "identity_unverified")
	want(t, h.AsPeer(shop, "POST", "/v1/operations/license.issue/authorize", body("token-rival", "purchase", "p-1")), 403, "identity_unverified")
	want(t, h.AsPeer(connector(1), "POST", "/v1/operations/license.issue/authorize", body("token-c-77", "purchase", "p-1")), 401, "identity_required")
	// A principal the rule does not name.
	want(t, h.AsPeer(orders, "POST", "/v1/operations/report.generate/authorize", body("token-c-77", "report", "daily")), 403, "no_matching_policy")
	want(t, h.AsPeer(orders, "POST", "/v1/operations/report.generate/authorize", body("token-ana-analyst", "report", "daily")), 200, "")

	evs := h.Do("ana", "GET", "/v1/audit?action=decision.operation&order=asc", nil)
	if n := len(evs.Body["events"].([]any)); n != 7 {
		t.Fatalf("%d decisions on the record, want 7 (the caller without a workload identity never reached a decision)", n)
	}
	if strings.Contains(string(evs.Raw), "token-c-77") || strings.Contains(string(evs.Raw), resp.Grant) {
		t.Fatal("a credential is in the audit trail")
	}
	// The recorded decisions feed the simulation.
	sim := h.Do("oto", "POST", "/v1/simulations", map[string]any{"source": string(examples.Workshop("before"))})
	want(t, sim, 200, "")
	rep := sim.Body["report"].(map[string]any)
	if rep["samples"].(float64) != 5 || rep["newDenials"].(float64) != 2 {
		t.Fatalf("simulation over recorded decisions: %s", sim.Raw)
	}
}

func TestDelegation(t *testing.T) {
	h, _ := released(t)
	bot := identity.Workload("stit.test", "workshop", "production", "orders-api")
	k1, k2, k3, k4 := keys.FromSeed("agent", 61), keys.FromSeed("agent", 62), keys.FromSeed("agent", 63), keys.FromSeed("agent", 64)
	jwk := func(k *keys.Key) json.RawMessage {
		b, _ := json.Marshal(jose.NewJWK(k.Public()))
		return b
	}
	proof := func(k *keys.Key, boundTo string) Opt {
		p, _ := grant.Prove(boundTo, ProofAudience, k.Private, h.Now())
		return Header(ProofHeader, p)
	}
	root := h.Do("c-77", "POST", "/v1/delegations", map[string]any{"agent": "shopping-assistant", "task": "find my last order", "tools": []string{"order.read", "order.search"}, "budget": 25, "minutes": 30, "jwk": jwk(k1)})
	want(t, root, 201, "")
	rootID := root.Body["id"].(string)

	auth := func(k *keys.Key, dlg, op string) Result {
		return h.AsPeer(bot, "POST", "/v1/operations/"+op+"/authorize", map[string]any{"delegation": dlg, "resource": map[string]string{"type": "order", "id": "o-1"}, "jwk": jwk(k)}, proof(k, dlg))
	}
	r := auth(k1, rootID, "order.read")
	want(t, r, 200, "")
	var resp AuthorizeResponse
	r.Into(&resp)
	v := verifier(t, h, "orders-broker", nil)
	c, err := v.Inspect(resp.Grant, grant.Expect{})
	if err != nil || c.Subject != "c-77" || c.Session != rootID || c.Budget != 24 {
		t.Fatalf("delegated grant: %+v %v", c, err)
	}
	// A tool that was not delegated, and a key that is not the task's.
	want(t, auth(k1, rootID, "report.generate"), 403, "tool_not_delegated")
	want(t, auth(k2, rootID, "order.read"), 403, "proof_key_mismatch")
	want(t, h.AsPeer(bot, "POST", "/v1/operations/order.read/authorize", map[string]any{"delegation": rootID, "resource": map[string]string{"type": "order", "id": "o-1"}, "jwk": jwk(k1)}), 401, "proof_missing")

	// A child asks for more than the parent has: it gets the intersection,
	// the parent's remaining budget at most, and no later deadline.
	child := h.AsPeer(bot, "POST", "/v1/delegations/"+rootID+"/children", map[string]any{"agent": "search-helper", "task": "search", "tools": []string{"order.search", "order.refund", "license.issue"}, "budget": 1000, "minutes": 600, "jwk": jwk(k2)}, proof(k1, rootID))
	want(t, child, 201, "")
	var cd Delegation
	child.Into(&cd)
	if strings.Join(cd.Tools, ",") != "order.search" || cd.Budget != 24 || cd.Depth != 1 || cd.Root != rootID || cd.ExpiresAt.After(start.Add(30*time.Minute)) {
		t.Fatalf("child: %+v", cd)
	}
	want(t, h.AsPeer(bot, "POST", "/v1/delegations/"+rootID+"/children", map[string]any{"agent": "x", "task": "t", "tools": []string{"license.issue"}, "budget": 1, "minutes": 1, "jwk": jwk(k3)}, proof(k1, rootID)), 403, "tool_not_delegated")
	// Only the task itself can delegate.
	want(t, h.AsPeer(bot, "POST", "/v1/delegations/"+rootID+"/children", map[string]any{"agent": "x", "task": "t", "tools": []string{"order.read"}, "budget": 1, "minutes": 1, "jwk": jwk(k3)}, proof(k3, rootID)), 403, "proof_key_mismatch")

	// The child's spending reduces the parent's budget: search costs 10.
	want(t, auth(k2, cd.ID, "order.search"), 200, "")
	want(t, auth(k2, cd.ID, "order.search"), 200, "")
	// 1 + 10 + 10 = 21 spent of 25: neither the child nor the parent can
	// afford another search, although the child's own ceiling is 24.
	want(t, auth(k2, cd.ID, "order.search"), 429, "delegation_budget_exhausted")
	want(t, auth(k1, rootID, "order.search"), 429, "delegation_budget_exhausted")
	want(t, auth(k1, rootID, "order.read"), 200, "")

	// Delegation depth is bounded.
	grand := h.AsPeer(bot, "POST", "/v1/delegations/"+cd.ID+"/children", map[string]any{"agent": "g", "task": "t", "tools": []string{"order.search"}, "budget": 1, "minutes": 5, "jwk": jwk(k3)}, proof(k2, cd.ID))
	want(t, grand, 201, "")
	var gd Delegation
	grand.Into(&gd)
	want(t, h.AsPeer(bot, "POST", "/v1/delegations/"+gd.ID+"/children", map[string]any{"agent": "gg", "task": "t", "tools": []string{"order.search"}, "budget": 1, "minutes": 5, "jwk": jwk(k4)}, proof(k3, gd.ID)), 403, "delegation_too_deep")

	// Revoking the parent ends every descendant.
	want(t, h.Do("c-88", "POST", "/v1/delegations/"+rootID+"/revoke", map[string]any{"reason": "x"}), 404, "not_found")
	rv := h.Do("c-77", "POST", "/v1/delegations/"+rootID+"/revoke", map[string]any{"reason": "done"})
	want(t, rv, 202, "")
	if len(rv.Body["ended"].([]any)) != 3 {
		t.Fatalf("ended: %s", rv.Raw)
	}
	want(t, auth(k2, cd.ID, "order.search"), 403, "delegation_ended")
	want(t, auth(k3, gd.ID, "order.search"), 403, "delegation_ended")
	// Grants issued before the revocation die with it.
	var set revocation.Set
	st := h.Do("oto", "GET", "/v1/revocations", nil)
	if st.Body["revoked"].(map[string]any)["sessions"].(float64) != 3 {
		t.Fatalf("revocations: %s", st.Raw)
	}
	_ = set
	// An expired task is over even without a revocation.
	late := h.Do("c-77", "POST", "/v1/delegations", map[string]any{"agent": "a", "task": "t", "tools": []string{"order.read"}, "budget": 5, "minutes": 1, "jwk": jwk(k4)})
	h.Advance(2 * time.Minute)
	want(t, auth(k4, late.Body["id"].(string), "order.read"), 403, "delegation_ended")
}

func TestIdempotencyAndPreconditions(t *testing.T) {
	h, _ := released(t)
	inc := map[string]any{"title": "suspicious logins", "service": "orders-db"}
	a := h.Do("oto", "POST", "/v1/incidents", inc, Header("Idempotency-Key", "k-1"))
	want(t, a, 201, "")
	b := h.Do("oto", "POST", "/v1/incidents", inc, Header("Idempotency-Key", "k-1"))
	if b.Status != 201 || b.Body["id"] != a.Body["id"] || b.Header.Get("Stit-Idempotent-Replay") != "true" {
		t.Fatalf("replay created a second incident: %s vs %s", a.Raw, b.Raw)
	}
	want(t, h.Do("oto", "POST", "/v1/incidents", map[string]any{"title": "another"}, Header("Idempotency-Key", "k-1")), 409, "idempotency_key_reused")
	// The key belongs to the subject: somebody else's request is not replayed.
	other := h.Do("vera", "POST", "/v1/incidents", inc, Header("Idempotency-Key", "k-1"))
	if other.Status != 201 || other.Body["id"] == a.Body["id"] {
		t.Fatalf("idempotency key shared between subjects: %s", other.Raw)
	}
	if l := h.Do("ana", "GET", "/v1/incidents", nil); len(l.Body["incidents"].([]any)) != 2 {
		t.Fatalf("incidents: %s", l.Raw)
	}

	// Drafts: create, edit with the version read, lose a race.
	want(t, h.Do("olga", "PUT", "/v1/drafts/production", map[string]any{"source": "a"}), 428, "precondition_required")
	c := h.Do("olga", "PUT", "/v1/drafts/production", map[string]any{"source": "a"}, Header("If-None-Match", "*"))
	want(t, c, 200, "")
	want(t, h.Do("olga", "PUT", "/v1/drafts/production", map[string]any{"source": "b"}, Header("If-None-Match", "*")), 412, "precondition_failed")
	g := h.Do("olga", "GET", "/v1/drafts/production", nil)
	tag := g.Header.Get("ETag")
	want(t, h.Do("olga", "PUT", "/v1/drafts/production", map[string]any{"source": "b"}, Header("If-Match", tag)), 200, "")
	want(t, h.Do("olga", "PUT", "/v1/drafts/production", map[string]any{"source": "c"}, Header("If-Match", tag)), 412, "precondition_failed")

	// Credentials in the query string are refused outright.
	want(t, h.call(h.API, "GET", "/v1/services?access_token=token-ana", nil), 400, "credential_in_query")
	want(t, h.call(h.API, "GET", "/v1/services", nil), 401, "authentication_required")
	want(t, h.call(h.API, "GET", "/v1/services", nil, Header("Authorization", "Bearer nope")), 401, "token_rejected")
	// Unknown fields are not silently ignored.
	want(t, h.Do("oto", "POST", "/v1/incidents", map[string]any{"title": "x", "sevrity": "low"}), 400, "body_malformed")
	if id := h.Do("ana", "GET", "/v1/services", nil).Header.Get("Stit-Request-Id"); len(id) != 32 {
		t.Fatalf("request id %q", id)
	}
}

func TestOrganisationsAreIsolated(t *testing.T) {
	h, _ := released(t)
	h.RegisterDevice("mila")
	s := h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	want(t, s, 201, "")
	sid := s.Body["session"].(map[string]any)["id"].(string)
	rels := h.Do("oto", "GET", "/v1/releases", nil)
	rid := rels.Body["releases"].([]any)[0].(map[string]any)["id"].(string)

	// The other organisation's operator sees nothing, and what exists looks
	// exactly like what does not.
	for path, missing := range map[string]string{"/v1/policies/1": "/v1/policies/999", "/v1/releases/" + rid: "/v1/releases/rel-nope", "/v1/exposure/orders-db": "/v1/exposure/nope"} {
		real := h.Do("rival", "GET", path, nil)
		fake := h.Do("rival", "GET", missing, nil)
		if real.Status != 404 || real.Code() != "not_found" || fake.Code() != real.Code() {
			t.Fatalf("%s: %d %s / %d %s", path, real.Status, real.Code(), fake.Status, fake.Code())
		}
	}
	want(t, h.Do("rival", "POST", "/v1/sessions/"+sid+"/revoke", map[string]any{"reason": "x"}), 404, "not_found")
	for _, path := range []string{"/v1/policies", "/v1/sessions", "/v1/instances", "/v1/audit", "/v1/releases", "/v1/findings"} {
		r := h.Do("rival", "GET", path, nil)
		if r.Status != 200 || strings.Contains(string(r.Raw), "workshop") || strings.Contains(string(r.Raw), "mila") || strings.Contains(string(r.Raw), "connector-1") {
			t.Fatalf("%s leaks: %s", path, r.Raw)
		}
	}
	// A certificate of another organisation cannot ask for the first one's
	// operations or pose as its instance.
	foreign := identity.Workload("stit.test", "rival", "production", "shop-web")
	app := keys.FromSeed("app", 50)
	jwk, _ := json.Marshal(jose.NewJWK(app.Public()))
	r := h.AsPeer(foreign, "POST", "/v1/operations/license.issue/authorize", map[string]any{"subjectToken": "token-c-77", "resource": map[string]string{"type": "purchase", "id": "p-1"}, "jwk": json.RawMessage(jwk)})
	want(t, r, 403, "identity_unverified")
	fc := h.NewInstance(identity.Connector("stit.test", "rival", "production", "belgrade-dc", "connector-1"))
	fc.Sync()
	if fc.Manifest != nil {
		t.Fatal("an instance of another organisation received this organisation's bundle")
	}
}

func TestAuditTrail(t *testing.T) {
	h, _ := released(t)
	want(t, h.Do("mila", "GET", "/v1/audit", nil), 403, "forbidden")
	all := h.Do("ana", "GET", "/v1/audit?order=asc&limit=500", nil)
	evs := all.Body["events"].([]any)
	seen := map[string]bool{}
	for _, e := range evs {
		seen[e.(map[string]any)["action"].(string)] = true
	}
	for _, a := range []string{"instance.join", "policy.propose", "policy.approve", "release.start", "bundle.issue", "bundle.ack", "release.complete"} {
		if !seen[a] {
			t.Errorf("no %s event", a)
		}
	}
	// Paging by sequence.
	p1 := h.Do("ana", "GET", "/v1/audit?order=asc&limit=3", nil)
	p2 := h.Do("ana", "GET", "/v1/audit?order=asc&limit=3&after="+itoa(int64(p1.Body["next"].(float64))), nil)
	if p2.Body["events"].([]any)[0].(map[string]any)["seq"].(float64) != 4 {
		t.Fatalf("paging: %s", p2.Raw)
	}
	// Verification with and without anchored checkpoints.
	v := h.Do("ana", "GET", "/v1/audit/verify", nil)
	if v.Body["result"].(map[string]any)["ok"] != true || v.Body["result"].(map[string]any)["checkpoints"].(float64) != 0 {
		t.Fatalf("verify: %s", v.Raw)
	}
	want(t, h.Do("oto", "POST", "/v1/audit/checkpoint", nil), 200, "")
	v = h.Do("ana", "GET", "/v1/audit/verify", nil)
	if v.Body["result"].(map[string]any)["ok"] != true || v.Body["result"].(map[string]any)["checkpoints"].(float64) != 1 {
		t.Fatalf("verify with checkpoint: %s", v.Raw)
	}
	// An auditor sees decisions without device identifiers.
	h.RegisterDevice("mila")
	h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	d := h.Do("ana", "GET", "/v1/audit?action=decision.access", nil)
	if !strings.Contains(string(d.Raw), `"device":"[redacted]"`) {
		t.Fatalf("device identifiers visible to the auditor: %s", d.Raw)
	}
	if op := h.Do("oto", "GET", "/v1/audit?action=decision.access", nil); strings.Contains(string(op.Raw), `"device":"[redacted]"`) {
		t.Fatal("the operator view is redacted like the auditor's")
	}
}

func inventory(addr string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"collectedAt":1,"host":{"hostname":"db-1","kernel":"6.8.0","os":"Ubuntu 24.04"},"capabilities":{"landlockAbi":4},
	 "listeners":[{"proto":"tcp","family":"ipv4","address":%q,"port":5432,"scope":%q,"pid":1,"process":"postgres","uid":70},
	              {"proto":"tcp","family":"ipv6","address":"::1","port":5432,"scope":"loopback","pid":1,"process":"postgres","uid":70}],
	 "interfaces":[{"name":"eth0","addresses":["10.0.4.12/24","fe80::1/64"]}]}`, addr, map[bool]string{true: "loopback", false: "any"}[addr == "127.0.0.1"]))
}

func level(t *testing.T, h *Harness, service string) (float64, string) {
	t.Helper()
	r := h.Do("ana", "GET", "/v1/exposure/"+service+"?scenario=stolen-account&principal=group:dba", nil)
	want(t, r, 200, "")
	return r.Body["coverage"].(map[string]any)["level"].(float64), string(r.Raw)
}

func TestInventoryFindingsAndCoverage(t *testing.T) {
	h, _ := released(t)
	agent := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-db-1"))
	agent.Sync()
	agent.Sync()

	// The database listens on every interface.
	agent.Inventory = inventory("0.0.0.0")
	agent.Sync()
	f := h.Do("ana", "GET", "/v1/findings", nil)
	if len(f.Body["findings"].([]any)) != 1 || !strings.Contains(string(f.Raw), "direct-listener") {
		t.Fatalf("findings: %s", f.Raw)
	}
	if l, raw := level(t, h, "orders-db"); l != 0 || !strings.Contains(raw, "direct network path around the connector") {
		t.Fatalf("level %v with an open listener: %s", l, raw)
	}
	// It is rebound to loopback: the finding goes away, IPv4 and IPv6 are
	// proven on this host - and the service still has no protection mark,
	// because nobody tested the private segment.
	agent.Inventory = inventory("127.0.0.1")
	agent.Sync()
	if f := h.Do("ana", "GET", "/v1/findings", nil); len(f.Body["findings"].([]any)) != 0 {
		t.Fatalf("finding not cleared: %s", f.Raw)
	}
	if l, raw := level(t, h, "orders-db"); l != 0 || !strings.Contains(raw, "private segment") {
		t.Fatalf("level %v without a segment probe: %s", l, raw)
	}
	want(t, h.Do("ana", "POST", "/v1/evidence", map[string]any{"subject": "orders-db", "claim": exposure.ClaimPathSegment, "passed": true}), 403, "forbidden")
	want(t, h.Do("oto", "POST", "/v1/evidence", map[string]any{"subject": "nope", "claim": exposure.ClaimPathSegment, "passed": true}), 404, "not_found")
	want(t, h.Do("oto", "POST", "/v1/evidence", map[string]any{"subject": "orders-db", "claim": exposure.ClaimPathSegment, "passed": true, "reference": "probe run 2026-12-17 from app-1"}), 201, "")
	if l, raw := level(t, h, "orders-db"); l != 1 {
		t.Fatalf("level %v with all three paths proven: %s", l, raw)
	}
	// Sandbox evidence from the agent's probes raises the web shop.
	shopImage := "sha256:" + strings.Repeat("a", 64)
	svc := h.Do("ana", "GET", "/v1/exposure/shop-public", nil)
	if svc.Body["coverage"].(map[string]any)["level"].(float64) != 1 {
		t.Fatalf("shop before probes: %s", svc.Raw)
	}
	_ = shopImage
	var content struct {
		Workloads []struct {
			Name        string `json:"name"`
			ImageDigest string `json:"imageDigest"`
		} `json:"workloads"`
	}
	json.Unmarshal(agent.Manifest.Content, &content)
	digest := ""
	for _, w := range content.Workloads {
		if w.Name == "shop-web" {
			digest = w.ImageDigest
		}
	}
	agent.Evidence = []ProbeEvidence{{Workload: "shop-web", Profile: "isolated", ImageDigest: digest, CollectedAt: h.Now().Unix(), Active: true, Passed: true, Results: json.RawMessage(`[]`)}}
	agent.Sync()
	svc = h.Do("ana", "GET", "/v1/exposure/shop-public", nil)
	if svc.Body["coverage"].(map[string]any)["level"].(float64) != 3 {
		t.Fatalf("shop after passing probes: %s", svc.Raw)
	}
	// A profile that is not active on the host proves nothing.
	agent.Evidence = []ProbeEvidence{{Workload: "shop-web", ImageDigest: digest, CollectedAt: h.Now().Unix(), Active: false, Passed: true}}
	agent.Sync()
	svc = h.Do("ana", "GET", "/v1/exposure/shop-public", nil)
	if svc.Body["coverage"].(map[string]any)["level"].(float64) != 1 {
		t.Fatalf("inactive sandbox kept its level: %s", svc.Raw)
	}
	ov := h.Do("ana", "GET", "/v1/overview", nil)
	want(t, ov, 200, "")
	if ov.Body["services"].(float64) != 5 || ov.Body["nextStep"] == "" {
		t.Fatalf("overview: %s", ov.Raw)
	}
}

func TestBreakGlassAndContainment(t *testing.T) {
	h, c := released(t)
	bg := func(user string, body map[string]any) Result {
		return h.Do(user, "POST", "/v1/break-glass", body, h.WithProof(user))
	}
	req := map[string]any{"service": "admin-ssh", "reason": "policy release locked out the ops group", "minutes": 240}
	want(t, bg("oto", req), 403, "forbidden")
	want(t, bg("hana", req), 403, "device_not_verified")
	want(t, h.RegisterDevice("hana"), 201, "")
	want(t, bg("hana", map[string]any{"service": "admin-ssh", "reason": "x"}), 400, "reason_required")
	r := bg("hana", req)
	want(t, r, 201, "")
	sess := r.Body["session"].(map[string]any)
	exp, _ := time.Parse(time.RFC3339, sess["expiresAt"].(string))
	if sess["breakGlass"] != true || exp.Sub(h.Now()) > 30*time.Minute {
		t.Fatalf("emergency session: %s", r.Raw)
	}
	// It is on the record and a notification is waiting for the independent
	// channel.
	if evs := h.Do("ana", "GET", "/v1/audit?action=breakglass.open", nil); len(evs.Body["events"].([]any)) != 1 {
		t.Fatal("emergency access not on the record")
	}
	items, _ := h.Store.Outbox(context.Background(), 10)
	if len(items) != 1 || items[0].Topic != "breakglass" {
		t.Fatalf("outbox: %+v", items)
	}
	// Later, with a stale sign-in, the same person gets nothing.
	h.Tokens["token-hana"].AuthTime = h.Now().Add(-10 * time.Minute)
	want(t, bg("hana", req), 403, "fresh_authentication_required")

	// Containment: freeze a service during an incident.
	h.RegisterDevice("mila")
	s := h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	want(t, s, 201, "")
	inc := h.Do("oto", "POST", "/v1/incidents", map[string]any{"title": "unusual queries", "service": "orders-db", "severity": "critical"})
	id := inc.Body["id"].(string)
	fr := h.Do("oto", "POST", "/v1/incidents/"+id+"/contain", map[string]any{"action": "freeze-service", "reason": "contain"})
	want(t, fr, 202, "")
	if len(fr.Body["endedSessions"].([]any)) != 1 {
		t.Fatalf("contain: %s", fr.Raw)
	}
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "incident"}, h.WithProof("mila")), 403, "service_frozen")
	c.Sync()
	if c.Epoch == 0 {
		t.Fatal("the connector did not learn about the ended sessions")
	}
	view := h.Do("ana", "GET", "/v1/incidents/"+id, nil)
	if len(view.Body["timeline"].([]any)) < 2 || view.Body["serviceFrozen"] != true {
		t.Fatalf("incident view: %s", view.Raw)
	}
	want(t, h.Do("oto", "POST", "/v1/incidents/"+id+"/contain", map[string]any{"action": "unfreeze-service"}), 202, "")
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]any{"service": "orders-db", "purpose": "incident"}, h.WithProof("mila")), 201, "")
	want(t, h.Do("oto", "POST", "/v1/incidents/"+id+"/close", map[string]any{"summary": "false alarm", "recovered": []string{"orders-db"}}), 200, "")
}

// A candidate that starts refusing what the stable policy allowed stops its
// own rollout; one that refuses as much as before does not.
func TestRolloutHaltsWhenTheCandidateRefusesMore(t *testing.T) {
	for _, c := range []struct {
		name       string
		deniedPerc int
		halt       bool
	}{{"refusals rose", 60, true}, {"refusals as before", 3, false}} {
		t.Run(c.name, func(t *testing.T) {
			h := NewHarness(nil, start)
			var fleet []*FakeInstance
			seq := map[*FakeInstance]int64{}
			report := func(f *FakeInstance, n, deniedPerc int) {
				f.Events = nil
				for i := 0; i < n; i++ {
					seq[f]++
					typ := "flow.open"
					if i*100/n < deniedPerc {
						typ = "flow.deny"
					}
					f.Events = append(f.Events, audit.Event{Seq: seq[f], ID: fmt.Sprintf("%s-%d", f.ID.Name, seq[f]), Time: h.Now().Unix(), Type: typ, Subject: "mila", Reason: "test"})
				}
				f.Sync()
			}
			for i := 0; i < 10; i++ {
				f := h.NewInstance(connector(i))
				f.Sync()
				fleet = append(fleet, f)
			}
			h.Release(examples.Workshop("target"), fleet...)
			for _, f := range fleet {
				report(f, 100, 2) // the stable policy refuses 2 %
			}
			v2 := strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 3000", 1)
			number, hash, _ := h.Propose([]byte(v2))
			h.Approve("vera", number, hash)
			rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
			want(t, rel, 202, "")
			for _, f := range fleet {
				f.Sync()
			}
			var canary *FakeInstance
			for _, f := range fleet {
				var m struct {
					Policy PolicyRef `json:"policy"`
				}
				json.Unmarshal(f.Manifest.Content, &m)
				if m.Policy.Hash == hash {
					canary = f
				}
			}
			if canary == nil {
				t.Fatal("no canary")
			}
			canary.Sync() // the ack makes the candidate its active policy
			report(canary, 300, c.deniedPerc)
			for _, f := range fleet {
				if f != canary {
					report(f, 50, 2)
				}
			}
			h.Server.Tick(context.Background(), "workshop", "production")
			view := h.Do("ana", "GET", "/v1/releases/"+rel.Body["id"].(string), nil)
			relView := view.Body["release"].(map[string]any)
			halted := relView["state"] == StateHalted
			if halted != c.halt {
				t.Fatalf("halted=%v, want %v: %s", halted, c.halt, view.Raw)
			}
			if c.halt && !strings.Contains(relView["reason"].(string), "refused 60.0%") {
				t.Fatalf("reason: %v", relView["reason"])
			}
		})
	}
}

// After the CA and the keys were given up the database stays: its records of
// instances, what it issued and the checkpoints the old key signed.
func TestANewInstallationTakesOverTheDatabase(t *testing.T) {
	h, c := released(t)
	revoke := func(body map[string]any) Result { return h.Do("oto", "POST", "/v1/recovery/reconcile", body) }
	want(t, revoke(map[string]any{"reason": "stolen"}), 404, "not_found")
	want(t, h.Do("ana", "POST", "/v1/recovery/reconcile", map[string]any{"reason": "stolen", "everything": true}), 403, "forbidden")
	want(t, revoke(map[string]any{"reason": "stolen", "everything": true}), 202, "")
	h.Store.Tx(context.Background(), "workshop", func(tx store.Tx) error {
		set, err := tx.Revocations("production")
		if err != nil || set.Subjects["workshop/*"] != h.Now().Unix() {
			t.Errorf("cut-off %v, %v", set.Subjects, err)
		}
		return nil
	})

	if _, err := h.Server.Checkpoint(context.Background(), "workshop"); err != nil {
		t.Fatal(err)
	}
	verifies := func() bool {
		r := h.Do("ana", "GET", "/v1/audit/verify", nil)
		want(t, r, 200, "")
		return r.Body["result"].(map[string]any)["ok"].(bool)
	}
	old := h.Server.Keys.Audit
	h.Server.Keys.Audit = keys.FromSeed(keys.Audit, 78)
	if verifies() {
		t.Error("a checkpoint of an unknown key was accepted")
	}
	h.Server.Keys.FormerAudit = map[string]ed25519.PublicKey{old.ID: old.Public()}
	if !verifies() {
		t.Error("the trail does not verify across the change of the key")
	}

	// The same name under another site is refused as ever; under another
	// trust domain it is the instance that has come instead.
	other := c.ID
	other.Site = "elsewhere"
	sync := func(id identity.ID) Result {
		return h.AsPeer(id, "POST", "/agent/v1/sync", SyncRequest{Instance: id.Name, Version: "1.0.0"})
	}
	want(t, sync(other), 403, "instance_mismatch")
	h.Store.Tx(context.Background(), "workshop", func(tx store.Tx) error {
		var inst Instance
		ver, err := tx.GetDoc(kindInstance, envID("production", c.ID.Name), &inst)
		if err != nil {
			return err
		}
		was := c.ID
		was.TrustDomain = "old.test"
		inst.Identity = was.String()
		_, err = tx.PutDoc(kindInstance, envID("production", c.ID.Name), inst, ver)
		return err
	})
	r := sync(c.ID)
	want(t, r, 200, "")
	var resp SyncResponse
	r.Into(&resp)
	if resp.Bundle == nil {
		t.Error("the new instance got no policy")
	}
	if n := len(h.Do("ana", "GET", "/v1/audit?action=instance.replaced", nil).Body["events"].([]any)); n != 1 {
		t.Errorf("%d records of the replacement", n)
	}
}
