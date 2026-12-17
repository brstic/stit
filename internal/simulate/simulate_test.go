package simulate

import (
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/decision"
)

var t0 = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

func engine(t *testing.T, src string) *decision.Engine {
	t.Helper()
	res, err := compile.Source("workshop", "production", []byte(src))
	if err != nil {
		t.Fatalf("%v %v", err, res.Issues)
	}
	return &decision.Engine{Set: res.Set, Revision: 1, Ledger: budget.NewMemory(), Clock: func() time.Time { return t0 }}
}

func customer(sub string) decision.Identity {
	return decision.Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: sub, Roles: []string{"customer"}}
}

func samples() []Sample {
	dba := decision.Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "mila", Groups: []string{"dba"}, Device: decision.Device{Verified: true}, AuthTime: t0, Risk: "low"}
	ops := decision.Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "ana", Groups: []string{"ops"}, Device: decision.Device{Verified: true}}
	var out []Sample
	for i := 0; i < 5; i++ {
		out = append(out, Sample{At: t0.Add(time.Duration(i) * time.Minute), Operation: &decision.OperationRequest{
			Identity: customer("c-77"), Workload: "orders-api", Operation: "order.read",
			Resource: decision.Resource{Type: "order", ID: "o-1", Found: true, Tenant: "workshop", Owner: "c-77"}}})
	}
	out = append(out,
		Sample{At: t0, Access: &decision.AccessRequest{Identity: dba, Service: "orders-db", Purpose: "maintenance"}},
		Sample{At: t0, Access: &decision.AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "maintenance"}},
		Sample{At: t0, Route: &decision.RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/products"}},
		Sample{At: t0, Route: &decision.RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/search"}},
		Sample{At: t0, Egress: &decision.EgressRequest{Workload: "shop-web", Service: "orders-broker"}},
		Sample{At: t0, Egress: &decision.EgressRequest{Workload: "shop-web", Service: "orders-db"}},
	)
	return out
}

func TestIdenticalPolicyChangesNothing(t *testing.T) {
	src := string(examples.Workshop("target"))
	r := Run(engine(t, src), engine(t, src), samples(), nil)
	if r.NewAllows != 0 || r.NewDenials != 0 || r.Unchanged != r.Samples || len(r.Rights.Added)+len(r.Rights.Removed) != 0 {
		t.Fatalf("%+v", r)
	}
	// Rules nobody exercised are reported, not silently passed.
	joined := strings.Join(r.BlindSpots, "\n")
	for _, want := range []string{"OperationPolicy/issue-license", "OperationPolicy/refund-order", "AccessPolicy/licensing-broker-admin", "RoutePolicy/shop-public-routes/checkout"} {
		if !strings.Contains(joined, want) {
			t.Errorf("blind spot %s missing", want)
		}
	}
	for _, exercised := range []string{"OperationPolicy/read-own-order", "AccessPolicy/dba-orders-db", "RoutePolicy/shop-public-routes/product-list", "EgressPolicy/shop-web-egress"} {
		if strings.Contains(joined, exercised+"\n") || strings.HasSuffix(joined, exercised) {
			t.Errorf("%s was exercised but is listed as a blind spot", exercised)
		}
	}
	if r.From != t0 || r.To != t0.Add(4*time.Minute) {
		t.Fatalf("period %v - %v", r.From, r.To)
	}
}

func TestChangesAreCounted(t *testing.T) {
	src := string(examples.Workshop("target"))
	// The candidate removes the customers' order read, stops the search
	// route and lets the web shop talk to the database directly.
	cand := strings.Replace(src, "operation: order.read\n  resource: order\n  checks:\n    - tenant_matches_verified_identity\n    - owner_matches_verified_subject", "operation: order.peek\n  resource: order\n  checks:\n    - tenant_matches_verified_identity\n    - owner_matches_verified_subject", 1)
	cand = strings.Replace(cand, "    - {id: search, methods: [GET], path: /search, auth: anonymous, cost: 10}\n", "", 1)
	cand = strings.Replace(cand, "    - {service: license-broker, purpose: \"licence issuance\"}", "    - {service: license-broker, purpose: \"licence issuance\"}\n    - {service: orders-db}", 1)
	r := Run(engine(t, src), engine(t, cand), samples(), nil)
	if r.NewDenials != 6 || r.NewAllows != 1 {
		t.Fatalf("new denials %d, new allows %d: %+v", r.NewDenials, r.NewAllows, r.Changes)
	}
	if r.Changes[0].Count != 5 || r.Changes[0].Action != "order.read" || r.Changes[0].After != "deny:no_matching_policy" {
		t.Fatalf("largest change: %+v", r.Changes[0])
	}
	found := false
	for _, a := range r.Rights.Added {
		found = found || a == "egress: shop-web -> service orders-db"
	}
	if !found {
		t.Fatalf("new right not listed: %v", r.Rights.Added)
	}
	if len(r.Rights.Removed) == 0 || len(r.Affected) != 3 {
		t.Fatalf("removed %v affected %v", r.Rights.Removed, r.Affected)
	}
}

// A candidate that would cut operators off from the system they manage is
// caught before any instance receives it.
func TestManagementInvariant(t *testing.T) {
	src := string(examples.Workshop("target"))
	inv := []Invariant{{Service: "admin-ssh", Principal: "group:ops"}}
	if r := Run(engine(t, src), engine(t, src), nil, inv); len(r.BreaksManagement) != 0 {
		t.Fatalf("%v", r.BreaksManagement)
	}
	locked := strings.Replace(src, `principals: ["group:ops", "agent:backup-bot"]`, `principals: ["agent:backup-bot"]`, 1)
	if r := Run(engine(t, src), engine(t, locked), nil, inv); len(r.BreaksManagement) != 1 {
		t.Fatalf("lock-out not detected: %v", r.BreaksManagement)
	}
	denied := src + "\n---\napiVersion: stit/v1\nkind: MandatoryDeny\nmetadata: {tenant: workshop, environment: production, name: freeze}\nspec: {services: [admin-ssh], reason: freeze}\n"
	if r := Run(engine(t, src), engine(t, denied), nil, inv); len(r.BreaksManagement) != 1 {
		t.Fatalf("mandatory deny lock-out not detected: %v", r.BreaksManagement)
	}
}
