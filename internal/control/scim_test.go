package control

import (
	"context"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/store"
)

// The identity provider says a person no longer works here: everything
// issued to them is void in every environment at once, a fresh sign-in is
// refused, and it is all on the record. Coming back lets them sign in again;
// nothing issued before comes back.
func TestSCIMDeprovisioningCutsAPersonOff(t *testing.T) {
	mem := store.NewMemory()
	h := NewHarness(mem, start)
	conn := h.NewInstance(connector(1))
	conn.Sync()
	if n, r := h.Release(examples.Workshop("target"), conn); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	want(t, h.RegisterDevice("mila"), 201, "")
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila")), 201, "")

	// Without the provider's token there is nothing to see.
	if r := h.SCIM("guess", "GET", "/scim/v2/Users", nil); r.Status != 401 {
		t.Fatalf("wrong token: %d %s", r.Status, r.Raw)
	}
	if r := h.Do("oto", "GET", "/scim/v2/Users", nil); r.Status != 401 {
		t.Fatalf("a console sign-in reached SCIM: %d %s", r.Status, r.Raw)
	}
	if r := h.SCIM("scim-workshop", "GET", "/scim/v2/ServiceProviderConfig", nil); r.Status != 200 || r.Body["patch"].(map[string]any)["supported"] != true {
		t.Fatalf("service provider config: %d %s", r.Status, r.Raw)
	}

	// The provider pushes the people it manages.
	user := func(name string) map[string]any {
		return map[string]any{"schemas": []string{scimUserSchema}, "userName": name, "displayName": name, "active": true, "externalId": "ext-" + name,
			"emails": []map[string]any{{"value": name + "@workshop.example", "type": "work", "primary": true}}}
	}
	created := h.SCIM("scim-workshop", "POST", "/scim/v2/Users", user("mila"))
	if created.Status != 201 || created.Body["userName"] != "mila" || created.Body["active"] != true {
		t.Fatalf("create: %d %s", created.Status, created.Raw)
	}
	id := created.Body["id"].(string)
	if r := h.SCIM("scim-workshop", "POST", "/scim/v2/Users", user("mila")); r.Status != 409 || r.Body["scimType"] != "uniqueness" {
		t.Fatalf("duplicate: %d %s", r.Status, r.Raw)
	}
	if r := h.SCIM("scim-workshop", "POST", "/scim/v2/Users", user("../oto")); r.Status != 400 {
		t.Fatalf("a userName with a path in it: %d %s", r.Status, r.Raw)
	}
	want(t, h.SCIM("scim-workshop", "POST", "/scim/v2/Users", user("oto")), 201, "")
	if r := h.SCIM("scim-workshop", "GET", `/scim/v2/Users?filter=userName%20eq%20%22mila%22`, nil); r.Status != 200 || r.Body["totalResults"] != float64(1) {
		t.Fatalf("filter: %d %s", r.Status, r.Raw)
	}
	// Another organisation's provider sees none of it.
	if r := h.SCIM("scim-rival", "GET", "/scim/v2/Users", nil); r.Status != 200 || r.Body["totalResults"] != float64(0) {
		t.Fatalf("rival sees: %s", r.Raw)
	}
	if r := h.SCIM("scim-rival", "PATCH", "/scim/v2/Users/"+id, map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "active", "value": false}}}); r.Status != 404 {
		t.Fatalf("rival deactivated a workshop user: %d %s", r.Status, r.Raw)
	}

	// Mila leaves. The provider deactivates her the way Entra does it.
	off := h.SCIM("scim-workshop", "PATCH", "/scim/v2/Users/"+id, map[string]any{"schemas": []string{scimPatchSchema},
		"Operations": []map[string]any{{"op": "Replace", "path": "active", "value": "False"}}})
	if off.Status != 200 || off.Body["active"] != false {
		t.Fatalf("deactivate: %d %s", off.Status, off.Raw)
	}
	for _, env := range []string{"production", "staging"} {
		var set map[string]int64
		mem.Tx(context.Background(), "workshop", func(tx store.Tx) error {
			rs, err := tx.Revocations(env)
			set = rs.Subjects
			return err
		})
		if set["workshop/mila"] == 0 {
			t.Fatalf("mila is not revoked in %s: %v", env, set)
		}
	}
	// The connector hears it with its next sync.
	if r := conn.Sync(); r.Status != 200 {
		t.Fatalf("sync: %d %s", r.Status, r.Raw)
	}
	// Her sign-in is dead, and so is a fresh one.
	want(t, h.Do("mila", "GET", "/v1/me", nil), 401, "subject_deprovisioned")
	h.Advance(5 * time.Minute)
	want(t, h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila")), 401, "subject_deprovisioned")
	// Nobody else is touched.
	want(t, h.Do("oto", "GET", "/v1/me", nil), 200, "")

	// She comes back: a new sign-in works, what was issued before does not.
	back := h.SCIM("scim-workshop", "PATCH", "/scim/v2/Users/"+id, map[string]any{"Operations": []map[string]any{{"op": "replace", "value": map[string]any{"active": true}}}})
	if back.Status != 200 || back.Body["active"] != true {
		t.Fatalf("reactivate: %d %s", back.Status, back.Raw)
	}
	want(t, h.Do("mila", "GET", "/v1/me", nil), 200, "")

	// Deleting a user is a deactivation that also forgets the record.
	h.Advance(time.Minute)
	if r := h.SCIM("scim-workshop", "DELETE", "/scim/v2/Users/"+id, nil); r.Status != 204 {
		t.Fatalf("delete: %d %s", r.Status, r.Raw)
	}
	if r := h.SCIM("scim-workshop", "GET", "/scim/v2/Users/"+id, nil); r.Status != 404 {
		t.Fatalf("deleted user still there: %d", r.Status)
	}
	h.Advance(5 * time.Minute)
	want(t, h.Do("mila", "GET", "/v1/me", nil), 401, "subject_deprovisioned")

	// Groups are kept as the provider describes them.
	g := h.SCIM("scim-workshop", "POST", "/scim/v2/Groups", map[string]any{"schemas": []string{scimGroupSchema}, "displayName": "dba", "members": []map[string]any{{"value": "u-1"}}})
	if g.Status != 201 {
		t.Fatalf("group: %d %s", g.Status, g.Raw)
	}
	gid := g.Body["id"].(string)
	p := h.SCIM("scim-workshop", "PATCH", "/scim/v2/Groups/"+gid, map[string]any{"Operations": []map[string]any{
		{"op": "add", "path": "members", "value": []map[string]any{{"value": "u-2"}, {"value": "u-1"}}},
		{"op": "remove", "path": `members[value eq "u-1"]`},
	}})
	if ms := p.Body["members"].([]any); p.Status != 200 || len(ms) != 1 || ms[0].(map[string]any)["value"] != "u-2" {
		t.Fatalf("group patch: %d %s", p.Status, p.Raw)
	}

	// Every step is on the record.
	ev := h.Do("ana", "GET", "/v1/audit?actionPrefix=scim.&limit=50", nil)
	seen := map[string]int{}
	for _, e := range ev.Body["events"].([]any) {
		seen[e.(map[string]any)["action"].(string)]++
	}
	for _, a := range []string{"scim.user_created", "scim.deprovision", "scim.reactivate", "scim.user_deleted", "scim.group_created", "scim.group_updated"} {
		if seen[a] == 0 {
			t.Errorf("no %s on the record: %v", a, seen)
		}
	}
	if seen["scim.deprovision"] != 2 {
		t.Errorf("deprovisioned %d times, want 2 (deactivation and deletion): %v", seen["scim.deprovision"], seen)
	}
}
