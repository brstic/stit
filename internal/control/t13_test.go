package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/store"
)

// deafTrail is a store whose audit trail can be made to refuse entries: a
// full disk, a broken chain, a database that no longer takes writes there.
type deafTrail struct {
	store.Store
	down atomic.Bool
	lost atomic.Int64
}

var errTrail = errors.New("audit trail unavailable")

type deafTx struct {
	store.Tx
	d *deafTrail
}

func (t deafTx) AppendAudit(e *store.AuditEvent) error {
	if t.d.down.Load() {
		t.d.lost.Add(1)
		return errTrail
	}
	return t.Tx.AppendAudit(e)
}

func (d *deafTrail) Tx(ctx context.Context, tenant string, fn func(store.Tx) error) error {
	return d.Store.Tx(ctx, tenant, func(tx store.Tx) error { return fn(deafTx{tx, d}) })
}

// T13, control plane part: while the trail takes no entries, nothing that
// changes who may do what happens - not even the changes an operator would
// want most. The state after the outage is the state before it.
func TestT13NoPrivilegedChangeWithoutARecord(t *testing.T) {
	mem := store.NewMemory()
	d := &deafTrail{Store: mem}
	h := NewHarness(d, start)
	mem.Clock = h.Now
	conn := h.NewInstance(connector(1))
	conn.Sync()
	if n, r := h.Release(examples.Workshop("target"), conn); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	for _, u := range []string{"mila", "oto", "hana", "olga", "vera", "lena", "sava"} {
		want(t, h.RegisterDevice(u), 201, "")
	}
	open := h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	want(t, open, 201, "")
	session := open.Body["session"].(map[string]any)["id"].(string)
	changed := strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 1800", "maxSessionSeconds: 1200", 1)
	number, hash, r := h.Propose([]byte(changed))
	want(t, r, 201, "")
	want(t, h.Approve("vera", number, hash), 201, "")

	snapshot := func() string {
		var out []string
		for _, path := range []string{"/v1/sessions", "/v1/revocations", "/v1/releases", "/v1/policies", "/v1/devices", "/v1/delegations", "/v1/incidents", "/v1/evidence", "/v1/management", "/v1/instances"} {
			r := h.Do("oto", "GET", path, nil)
			out = append(out, path+" "+string(r.Raw))
		}
		return strings.Join(out, "\n")
	}
	trail := func() int {
		r := h.Do("ana", "GET", "/v1/audit?limit=1000", nil)
		return len(r.Body["events"].([]any))
	}
	before, entries := snapshot(), trail()

	d.down.Store(true)
	key := keys.FromSeed("agent", 71)
	jwk, _ := json.Marshal(jose.NewJWK(key.Public()))
	shop := identity.Workload("stit.test", "workshop", "production", "shop-web")
	attempts := map[string]func() Result{
		"release": func() Result {
			return h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
		},
		"new revision": func() Result {
			return h.Do("olga", "POST", "/v1/policies", map[string]any{"source": strings.Replace(changed, "1200", "900", 1), "summary": "quiet"})
		},
		"session": func() Result {
			return h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "orders-db", "purpose": "incident"}, h.WithProof("mila"))
		},
		"emergency access": func() Result {
			return h.Do("hana", "POST", "/v1/break-glass", map[string]any{"service": "orders-db", "reason": "nobody is looking right now"}, h.WithProof("hana"))
		},
		"revoke session": func() Result {
			return h.Do("oto", "POST", "/v1/sessions/"+session+"/revoke", map[string]string{"reason": "x"})
		},
		"revoke subject": func() Result {
			return h.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]string{"reason": "x"})
		},
		"device": func() Result {
			return h.Do("kosta", "POST", "/v1/devices", map[string]string{"name": "quiet-laptop"}, Header(ProofHeader, "x"))
		},
		"management invariant": func() Result {
			return h.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []any{}}, Header("If-None-Match", "*"))
		},
		"delegation": func() Result {
			return h.Do("mila", "POST", "/v1/delegations", map[string]any{"agent": "a", "task": "t", "tools": []string{"connect:orders-db"}, "budget": 5, "minutes": 5, "jwk": json.RawMessage(jwk)})
		},
		"evidence": func() Result {
			return h.Do("oto", "POST", "/v1/evidence", map[string]any{"subject": "orders-db", "claim": "path-closed:segment", "passed": true})
		},
		"incident": func() Result {
			return h.Do("oto", "POST", "/v1/incidents", map[string]any{"title": "quiet", "severity": "high"})
		},
		"operation grant": func() Result {
			return h.AsPeer(shop, "POST", "/v1/operations/order.read/authorize", map[string]any{"subjectToken": "token-c-77", "resource": map[string]string{"type": "order", "id": "o-1001"}, "jwk": json.RawMessage(jwk)})
		},
		"refund approval": func() Result {
			return h.Do("lena", "POST", "/v1/operations/order.refund/approvals", map[string]any{"requester": "sava", "workload": "support-desk", "resource": map[string]string{"type": "order", "id": "o-1001"},
				"amount": 4000000, "paramsHash": "sha256:" + strings.Repeat("0", 64), "intent": "i-1"}, h.WithProof("lena"))
		},
	}
	for name, try := range attempts {
		r := try()
		if r.Status < 400 {
			t.Errorf("%s went through without a record: %d %s", name, r.Status, r.Raw)
		}
		if g, _ := r.Body["grant"].(string); g != "" {
			t.Errorf("%s: a grant left the control plane without a record", name)
		}
	}
	// An instance reporting in is not told that its events were taken.
	conn.Events = []audit.Event{{Seq: 1, Type: "flow.open", Service: "orders-db", Subject: "mila"}}
	conn.Sync()
	if conn.Last.EventsAcked != 0 {
		t.Errorf("events acknowledged while the trail was deaf: %d", conn.Last.EventsAcked)
	}
	if d.lost.Load() == 0 {
		t.Fatal("the outage was not exercised")
	}
	d.down.Store(false)

	if after := snapshot(); after != before {
		t.Errorf("state changed during the outage:\n--- before\n%s\n--- after\n%s", before, after)
	}
	if n := trail(); n != entries {
		t.Errorf("the trail grew by %d entries it had refused", n-entries)
	}
	// The trail is intact and work resumes, every step on the record again.
	v := h.Do("ana", "GET", "/v1/audit/verify", nil)
	if res, _ := v.Body["result"].(map[string]any); v.Status != 200 || res["ok"] != true {
		t.Fatalf("chain after the outage: %s", v.Raw)
	}
	want(t, h.Do("oto", "POST", "/v1/sessions/"+session+"/revoke", map[string]string{"reason": "after"}), 202, "")
	conn.Sync()
	if conn.Last.EventsAcked != 1 {
		t.Errorf("the instance's event was lost in the outage: acked %d", conn.Last.EventsAcked)
	}
	if n := trail(); n <= entries {
		t.Error("nothing was recorded after the outage")
	}
}
