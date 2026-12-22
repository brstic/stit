package decision

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/policy"
)

// Wednesday 2026-12-16 10:00 Europe/Belgrade.
var t0 = time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)

func engine(t testing.TB) *Engine {
	t.Helper()
	d, issues := policy.Parse(examples.Workshop("target"))
	if policy.HasErrors(issues) {
		t.Fatal(issues)
	}
	set, issues := policy.Compile("workshop", "production", d)
	if policy.HasErrors(issues) {
		t.Fatal(issues)
	}
	now := t0
	return &Engine{Set: set, Revision: 42, NotAfter: t0.Add(15 * time.Minute), Ledger: budget.NewMemory(), Clock: func() time.Time { return now }}
}

func customer(sub string) Identity {
	return Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: sub, Roles: []string{"customer"}}
}

func order(id, tenant, owner string) Resource {
	return Resource{Type: "order", ID: id, Found: true, Tenant: tenant, Owner: owner}
}

func readOrder(id Identity, res Resource) OperationRequest {
	return OperationRequest{Identity: id, Workload: "orders-api", Operation: "order.read", Resource: res}
}

func want(t *testing.T, d Decision, allow bool, reason, stage string) {
	t.Helper()
	if d.Allow != allow || d.Reason != reason || (stage != "" && d.Stage != stage) {
		t.Fatalf("decision = allow:%v reason:%s stage:%s (trace %+v), want allow:%v reason:%s stage:%s", d.Allow, d.Reason, d.Stage, d.Trace, allow, reason, stage)
	}
}

func TestReadOwnOrder(t *testing.T) {
	e := engine(t)
	d := e.AuthorizeOperation(context.Background(), readOrder(customer("c-77"), order("o-1001", "workshop", "c-77")))
	want(t, d, true, ReasonOK, StageQuota)
	if d.Policy != "read-own-order" || d.Revision != 42 {
		t.Fatalf("policy %s rev %d", d.Policy, d.Revision)
	}
	g := d.Grant
	if g == nil || g.Audience != "orders-broker" || g.TTL != 20*time.Second || g.MaxUses != 1 || g.Limits.MaxRows != 1 ||
		strings.Join(g.Limits.Fields, ",") != "order_id,status,total,currency" {
		t.Fatalf("grant template: %+v", g)
	}
	// The trace walks the stages in the fixed order.
	var stages []string
	for _, s := range d.Trace {
		stages = append(stages, s.Stage)
	}
	if strings.Join(stages, ">") != "identity>mandatory>environment>service>object>quota" {
		t.Fatalf("stage order: %v", stages)
	}
}

func TestOperationDenials(t *testing.T) {
	ctx := context.Background()
	mine := order("o-1001", "workshop", "c-77")
	cases := []struct {
		name   string
		req    OperationRequest
		reason string
		stage  string
	}{
		{"unverified", readOrder(Identity{Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}}, mine), ReasonUnverified, StageIdentity},
		{"identity of another organisation", readOrder(Identity{Verified: true, Tenant: "rival", Subject: "c-77", Roles: []string{"customer"}}, mine), ReasonTenant, StageIdentity},
		{"test identity in production", readOrder(Identity{Verified: true, Tenant: "workshop", Environment: "test", Subject: "c-77", Roles: []string{"customer"}}, mine), ReasonEnvironment, StageEnvironment},
		{"somebody else's order", readOrder(customer("c-77"), order("o-2002", "workshop", "c-88")), ReasonObject, StageObject},
		{"another tenant's order", readOrder(customer("c-77"), order("o-3003", "rival", "c-77")), ReasonObject, StageObject},
		{"order that does not exist", readOrder(customer("c-77"), Resource{Type: "order", ID: "o-404"}), ReasonObject, StageObject},
		{"not a customer", readOrder(Identity{Verified: true, Tenant: "workshop", Subject: "u-1", Roles: []string{"support"}}, mine), ReasonNoPolicy, StageService},
		{"undeclared workload", OperationRequest{Identity: customer("c-77"), Workload: "ghost", Operation: "order.read", Resource: mine}, ReasonCaller, StageService},
		{"operation not granted to this workload", OperationRequest{Identity: customer("c-77"), Workload: "report-worker", Operation: "order.read", Resource: mine}, ReasonNoPolicy, StageService},
		{"undeclared operation", OperationRequest{Identity: customer("c-77"), Workload: "orders-api", Operation: "order.delete", Resource: mine}, ReasonNoPolicy, StageService},
		{"mandatory deny", OperationRequest{Identity: customer("c-77"), Workload: "shop-web", Operation: "license.export_all", Resource: Resource{Type: "purchase", Found: true, Tenant: "workshop", Owner: "c-77"}}, ReasonMandatoryDeny, StageMandatory},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := engine(t).AuthorizeOperation(ctx, c.req)
			want(t, d, false, c.reason, c.stage)
			if d.Grant != nil || len(d.Reservations) != 0 {
				t.Fatal("a denial must not carry a grant or reservations")
			}
		})
	}
}

// Not found, wrong tenant and wrong owner are indistinguishable to the caller.
func TestNoExistenceOracle(t *testing.T) {
	e := engine(t)
	ctx := context.Background()
	a := e.AuthorizeOperation(ctx, readOrder(customer("c-77"), Resource{Type: "order", ID: "o-404"}))
	b := e.AuthorizeOperation(ctx, readOrder(customer("c-77"), order("o-3003", "rival", "someone")))
	c := e.AuthorizeOperation(ctx, readOrder(customer("c-77"), order("o-2002", "workshop", "c-88")))
	if a.Reason != b.Reason || a.Stage != b.Stage || b.Reason != c.Reason || a.Trace[len(a.Trace)-1].Detail != b.Trace[len(b.Trace)-1].Detail {
		t.Fatalf("responses differ: %s/%s/%s", a.Reason, b.Reason, c.Reason)
	}
}

func TestLicenseConditions(t *testing.T) {
	ctx := context.Background()
	req := func(attrs map[string]any) OperationRequest {
		return OperationRequest{Identity: customer("c-77"), Workload: "shop-web", Operation: "license.issue",
			Resource: Resource{Type: "purchase", ID: "p-1", Found: true, Tenant: "workshop", Owner: "c-77", Attrs: attrs}}
	}
	d := engine(t).AuthorizeOperation(ctx, req(map[string]any{"paid": true}))
	want(t, d, true, ReasonOK, "")
	if !d.Binding || d.Grant.Audience != "license-broker" || d.Grant.MaxUses != 1 {
		t.Fatalf("binding grant: %+v", d)
	}
	want(t, engine(t).AuthorizeOperation(ctx, req(map[string]any{"paid": false})), false, ReasonCondition, StageObject)
	want(t, engine(t).AuthorizeOperation(ctx, req(nil)), false, ReasonCondition, StageObject)
	want(t, engine(t).AuthorizeOperation(ctx, req(map[string]any{"paid": true, "refunded": true})), false, ReasonCondition, StageObject)
	// "paid" must be a real boolean from the authoritative record.
	want(t, engine(t).AuthorizeOperation(ctx, req(map[string]any{"paid": "true"})), false, ReasonCondition, StageObject)
}

func TestAmountLimitsAndApproval(t *testing.T) {
	ctx := context.Background()
	support := Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "u-9", Roles: []string{"support"}}
	req := func(amount int64) OperationRequest {
		return OperationRequest{Identity: support, Workload: "orders-api", Operation: "order.refund", Amount: amount,
			Resource: Resource{Type: "order", ID: "o-1", Found: true, Tenant: "workshop", Owner: "c-1", Attrs: map[string]any{"paid": true, "recipient_confirmed": true}}}
	}
	d := engine(t).AuthorizeOperation(ctx, req(100000))
	want(t, d, true, ReasonOK, "")
	if d.NeedsApproval {
		t.Fatal("small refund asked for approval")
	}
	d = engine(t).AuthorizeOperation(ctx, req(600000))
	want(t, d, true, ReasonOK, "")
	if !d.NeedsApproval {
		t.Fatal("large refund did not ask for approval")
	}
	want(t, engine(t).AuthorizeOperation(ctx, req(5000001)), false, ReasonAmount, StageObject)
	want(t, engine(t).AuthorizeOperation(ctx, req(0)), false, ReasonAmount, StageObject)
	// The cumulative daily ceiling holds across many individually valid refunds.
	e := engine(t)
	granted := int64(0)
	now := t0
	e.Clock = func() time.Time { return now }
	for i := 0; i < 40; i++ {
		now = now.Add(61 * time.Second) // stay clear of the per-minute budgets
		e.NotAfter = now.Add(time.Hour)
		if d := e.AuthorizeOperation(ctx, req(4000000)); d.Allow {
			granted += 4000000
		} else if d.Reason != ReasonBudget {
			t.Fatalf("unexpected denial %s", d.Reason)
		}
	}
	if granted > 50000000 || granted < 48000000 {
		t.Fatalf("daily amount granted %d, ceiling 50000000", granted)
	}
}

func TestBudgets(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	mine := order("o-1", "workshop", "c-77")
	for i := 0; i < 30; i++ {
		if d := e.AuthorizeOperation(ctx, readOrder(customer("c-77"), mine)); !d.Allow {
			t.Fatalf("read %d denied: %s", i+1, d.Reason)
		}
	}
	d := e.AuthorizeOperation(ctx, readOrder(customer("c-77"), mine))
	want(t, d, false, ReasonBudget, StageQuota)
	if d.RetryAfter <= 0 || d.RetryAfter > time.Minute {
		t.Fatalf("retry after %v", d.RetryAfter)
	}
	// Another customer is unaffected by the first one's budget.
	want(t, e.AuthorizeOperation(ctx, readOrder(customer("c-88"), order("o-2", "workshop", "c-88"))), true, ReasonOK, "")
	// Evaluation alone never charges.
	e2 := engine(t)
	for i := 0; i < 100; i++ {
		if d := e2.EvaluateOperation(readOrder(customer("c-77"), mine)); !d.Allow {
			t.Fatal("dry run was charged")
		}
	}
	// Ledger failure denies.
	e3 := engine(t)
	e3.Ledger = budget.Unavailable{}
	want(t, e3.AuthorizeOperation(ctx, readOrder(customer("c-77"), mine)), false, ReasonDependency, StageQuota)
	e3.Ledger = nil
	want(t, e3.AuthorizeOperation(ctx, readOrder(customer("c-77"), mine)), false, ReasonDependency, StageQuota)
}

// Weighted costs share the workload's pool: reads, searches and reports all
// draw from the tenant's 3000 units per minute.
func TestWeightedSharedPool(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	analyst := func(i int) Identity {
		return Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "a-" + string(rune('a'+i)), Roles: []string{"analyst"}}
	}
	report := Resource{Type: "report", ID: "daily", Found: true, Tenant: "workshop"}
	granted := 0
	for i := 0; i < 40; i++ {
		if d := e.AuthorizeOperation(ctx, OperationRequest{Identity: analyst(i % 20), Workload: "orders-api", Operation: "report.generate", Resource: report}); d.Allow {
			granted++
		}
	}
	if granted != 30 {
		t.Fatalf("%d reports granted, want exactly 30 (3000 units / 100)", granted)
	}
	// The pool is empty for cheap reads of the same workload too.
	want(t, e.AuthorizeOperation(ctx, readOrder(customer("c-77"), order("o-1", "workshop", "c-77"))), false, ReasonBudget, StageQuota)
}

func TestExpiredPolicyDeniesEverything(t *testing.T) {
	e := engine(t)
	e.Clock = func() time.Time { return t0.Add(15 * time.Minute) }
	want(t, e.AuthorizeOperation(context.Background(), readOrder(customer("c-77"), order("o-1", "workshop", "c-77"))), false, ReasonPolicyExpired, StageEnvironment)
	if d := e.AuthorizeRoute(context.Background(), RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/products"}); d.Allow {
		t.Fatal("route served on expired policy")
	}
	if d := e.AuthorizeEgress(context.Background(), EgressRequest{Workload: "shop-web", Service: "orders-broker"}); d.Allow {
		t.Fatal("egress allowed on expired policy")
	}
}

func dba() Identity {
	return Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "mila", Groups: []string{"dba"},
		Device: Device{ID: "laptop-1", Verified: true}, AuthTime: t0.Add(-5 * time.Minute), Risk: "low"}
}

func TestAccess(t *testing.T) {
	ctx := context.Background()
	d := engine(t).AuthorizeAccess(ctx, AccessRequest{Identity: dba(), Service: "orders-db", Purpose: "maintenance"})
	want(t, d, true, ReasonOK, "")
	if d.Grant.Audience != "connector:belgrade-dc" || d.Grant.TTL != 30*time.Minute || !d.Grant.Critical || d.Grant.MaxUses != 32 {
		t.Fatalf("grant: %+v", d.Grant)
	}
	mut := func(f func(*Identity)) Identity { i := dba(); f(&i); return i }
	cases := []struct {
		name    string
		id      Identity
		service string
		purpose string
		reason  string
	}{
		{"no device", mut(func(i *Identity) { i.Device.Verified = false }), "orders-db", "maintenance", ReasonDevice},
		{"stale authentication", mut(func(i *Identity) { i.AuthTime = t0.Add(-16 * time.Minute) }), "orders-db", "maintenance", ReasonStaleAuth},
		{"no authentication time", mut(func(i *Identity) { i.AuthTime = time.Time{} }), "orders-db", "maintenance", ReasonStaleAuth},
		{"high risk", mut(func(i *Identity) { i.Risk = "high" }), "orders-db", "maintenance", ReasonRisk},
		{"unknown risk is treated as high", mut(func(i *Identity) { i.Risk = "" }), "orders-db", "maintenance", ReasonRisk},
		{"wrong purpose", dba(), "orders-db", "curiosity", ReasonPurpose},
		{"missing purpose", dba(), "orders-db", "", ReasonPurpose},
		{"not in group", mut(func(i *Identity) { i.Groups = []string{"developers"} }), "orders-db", "maintenance", ReasonNoPolicy},
		{"unknown service", dba(), "payroll-db", "maintenance", ReasonNoPolicy},
		{"public service", dba(), "shop-public", "maintenance", ReasonNoPolicy},
		{"contractor is denied whatever else is true", mut(func(i *Identity) { i.Groups = []string{"dba", "contractors"} }), "orders-db", "maintenance", ReasonMandatoryDeny},
		{"other tenant", mut(func(i *Identity) { i.Tenant = "rival" }), "orders-db", "maintenance", ReasonTenant},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := engine(t).AuthorizeAccess(ctx, AccessRequest{Identity: c.id, Service: c.service, Purpose: c.purpose})
			want(t, d, false, c.reason, "")
		})
	}
}

func TestAccessWindowAndSessionBudget(t *testing.T) {
	ctx := context.Background()
	ops := Identity{Verified: true, Tenant: "workshop", Environment: "production", Subject: "ana", Groups: []string{"ops"}, Device: Device{Verified: true}}
	e := engine(t)
	want(t, e.AuthorizeAccess(ctx, AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "maintenance"}), true, ReasonOK, "")
	// 21:00 Belgrade on a weekday is outside 07:00-20:00.
	night := time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)
	e.Clock = func() time.Time { return night }
	e.NotAfter = night.Add(time.Hour)
	want(t, e.AuthorizeAccess(ctx, AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "maintenance"}), false, ReasonWindow, "")
	// Saturday is not in the list.
	sat := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	e.Clock = func() time.Time { return sat }
	e.NotAfter = sat.Add(time.Hour)
	want(t, e.AuthorizeAccess(ctx, AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "maintenance"}), false, ReasonWindow, "")

	e2 := engine(t)
	for i := 0; i < 10; i++ {
		want(t, e2.AuthorizeAccess(ctx, AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "backup"}), true, ReasonOK, "")
	}
	want(t, e2.AuthorizeAccess(ctx, AccessRequest{Identity: ops, Service: "admin-ssh", Purpose: "backup"}), false, ReasonBudget, StageQuota)
}

func TestRoutes(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	rr := func(method, path string, id Identity) RouteDecision {
		return e.AuthorizeRoute(ctx, RouteRequest{Host: "shop.workshop.example", Method: method, Path: path, Identity: id, Client: "203.0.113.9"})
	}
	if d := rr("GET", "/products", Identity{}); !d.Allow || d.Route.ID != "product-list" || d.Workload != "shop-web" {
		t.Fatalf("product list: %+v", d.Decision)
	}
	if d := rr("GET", "/products/MF-PRO", Identity{}); !d.Allow || d.Route.ID != "product" || d.Params["sku"] != "MF-PRO" {
		t.Fatalf("template: %+v %v", d.Decision, d.Params)
	}
	if d := rr("GET", "/static/css/site.css", Identity{}); !d.Allow || d.Route.ID != "assets" || !d.Route.Static {
		t.Fatalf("prefix: %+v", d.Decision)
	}
	if d := rr("GET", "/staticfiles", Identity{}); d.Allow {
		t.Fatal("prefix matched across a segment boundary")
	}
	for _, c := range []struct{ method, path, reason string }{
		{"GET", "/admin", ReasonRouteUnknown},
		{"DELETE", "/products", ReasonMethod},
		{"TRACE", "/products", ReasonMethod},
		{"GET", "/products/a/b", ReasonRouteUnknown},
		{"GET", "/orders/o-1", ReasonAuthRequired},
		{"POST", "/checkout", ReasonAuthRequired},
	} {
		if d := rr(c.method, c.path, Identity{}); d.Allow || d.Reason != c.reason {
			t.Errorf("%s %s: %s, want %s", c.method, c.path, d.Reason, c.reason)
		}
	}
	if d := e.AuthorizeRoute(ctx, RouteRequest{Host: "evil.example", Method: "GET", Path: "/products"}); d.Allow || d.Reason != ReasonRouteUnknown {
		t.Fatalf("unknown host: %+v", d.Decision)
	}
	if d := rr("GET", "/orders/o-1", customer("c-77")); !d.Allow || d.Params["id"] != "o-1" {
		t.Fatalf("authenticated route: %+v", d.Decision)
	}
	staff := Identity{Verified: true, Tenant: "workshop", Subject: "u-1", Roles: []string{"support"}}
	if d := rr("GET", "/orders/o-1", staff); d.Allow || d.Reason != ReasonNoPolicy {
		t.Fatalf("route reserved for customers: %+v", d.Decision)
	}
	other := Identity{Verified: true, Tenant: "rival", Subject: "c-1", Roles: []string{"customer"}}
	if d := rr("GET", "/orders/o-1", other); d.Allow || d.Reason != ReasonTenant {
		t.Fatalf("identity of another tenant: %+v", d.Decision)
	}
	// Search costs 10: 600 units per client per minute allow 60 searches.
	e2 := engine(t)
	n := 0
	for i := 0; i < 100; i++ {
		if d := e2.AuthorizeRoute(ctx, RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/search", Client: "203.0.113.9"}); d.Allow {
			n++
		}
	}
	if n != 60 {
		t.Fatalf("%d searches allowed, want 60", n)
	}
	if d := e2.AuthorizeRoute(ctx, RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/search", Client: "198.51.100.7"}); !d.Allow {
		t.Fatal("a different client was throttled by someone else's budget")
	}
}

func TestEgress(t *testing.T) {
	ctx := context.Background()
	e := engine(t)
	if d := e.AuthorizeEgress(ctx, EgressRequest{Workload: "shop-web", Service: "orders-broker"}); !d.Allow || d.Destination != "10.0.5.10:8443" {
		t.Fatalf("service egress: %+v", d)
	}
	if d := e.AuthorizeEgress(ctx, EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443, Method: "POST", Path: "/v1/charges"}); !d.Allow || d.NetworkOnly {
		t.Fatalf("host egress: %+v", d)
	}
	if d := e.AuthorizeEgress(ctx, EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443}); !d.Allow || !d.NetworkOnly {
		t.Fatalf("network-only egress must be flagged: %+v", d)
	}
	for name, c := range map[string]struct {
		req    EgressRequest
		reason string
	}{
		"direct database":            {EgressRequest{Workload: "shop-web", Service: "orders-db"}, ReasonEgress},
		"unlisted host":              {EgressRequest{Workload: "shop-web", Host: "evil.example", IP: "93.184.216.34", Port: 443}, ReasonEgress},
		"wrong port":                 {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 8443}, ReasonEgress},
		"wrong method":               {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443, Method: "GET", Path: "/v1/charges"}, ReasonEgress},
		"wrong path":                 {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443, Method: "POST", Path: "/v1/payouts"}, ReasonEgress},
		"path traversal":             {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443, Method: "POST", Path: "/v1/charges/../payouts"}, ReasonEgress},
		"name rebinding to metadata": {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "169.254.169.254", Port: 443}, ReasonEgressProtected},
		"name rebinding to loopback": {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "::ffff:127.0.0.1", Port: 443}, ReasonEgressProtected},
		"name rebinding to internal": {EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "10.0.4.12", Port: 443}, ReasonEgressProtected},
		"no resolved address":        {EgressRequest{Workload: "shop-web", Host: "api.payments.example", Port: 443}, ReasonEgress},
		"undeclared workload":        {EgressRequest{Workload: "ghost", Service: "orders-broker"}, ReasonCaller},
		"service of another rule":    {EgressRequest{Workload: "report-worker", Service: "license-broker"}, ReasonEgress},
	} {
		if d := e.AuthorizeEgress(ctx, c.req); d.Allow || d.Reason != c.reason {
			t.Errorf("%s: allow=%v reason=%s, want %s", name, d.Allow, d.Reason, c.reason)
		}
	}
	// perMinute on the payment rule.
	n := 0
	for i := 0; i < 130; i++ {
		if d := e.AuthorizeEgress(ctx, EgressRequest{Workload: "shop-web", Host: "api.payments.example", IP: "93.184.216.34", Port: 443, Method: "POST", Path: "/v1/charges"}); d.Allow {
			n++
		}
	}
	if n != 118 { // 120 per minute, two used above
		t.Fatalf("%d payment calls allowed", n)
	}
}

func TestPrincipals(t *testing.T) {
	id := Identity{Verified: true, Subject: "mila", Groups: []string{"dba"}, Roles: []string{"customer"}, Agent: "backup-bot", Workload: "orders-api"}
	for _, p := range []string{"user:mila", "group:dba", "role:customer", "authenticated-customer", "any-authenticated", "agent:backup-bot", "workload:orders-api"} {
		if !id.Has(p) {
			t.Errorf("missing %s", p)
		}
	}
	if (Identity{Subject: "mila", Groups: []string{"dba"}}).Has("group:dba") {
		t.Error("unverified identity has principals")
	}
}

// The local evaluation target from the specification: p99 at most 3 ms from a
// ready context to a decision, no network.
func TestEvaluationLatency(t *testing.T) {
	e := engine(t)
	req := readOrder(customer("c-77"), order("o-1", "workshop", "c-77"))
	const n = 5000
	durations := make([]time.Duration, n)
	for i := range durations {
		start := time.Now()
		e.EvaluateOperation(req)
		durations[i] = time.Since(start)
	}
	// Selection without sorting the whole slice is unnecessary at this size.
	for i := 1; i < n; i++ {
		for j := i; j > 0 && durations[j] < durations[j-1]; j-- {
			durations[j], durations[j-1] = durations[j-1], durations[j]
		}
	}
	p99 := durations[n*99/100]
	t.Logf("local evaluation p50=%v p99=%v", durations[n/2], p99)
	if p99 > 3*time.Millisecond {
		t.Fatalf("p99 %v exceeds the 3 ms target", p99)
	}
}

func BenchmarkEvaluateOperation(b *testing.B) {
	e := engine(b)
	req := readOrder(customer("c-77"), order("o-1", "workshop", "c-77"))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e.EvaluateOperation(req)
	}
}

func BenchmarkAuthorizeRoute(b *testing.B) {
	e := engine(b)
	e.Ledger = budget.NewMemory()
	rp := e.Set.Routes[0]
	rp.Spec.Budgets.ClientPerMinute, rp.Spec.Budgets.ServicePerMinute = 1<<40, 1<<40
	ctx := context.Background()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e.AuthorizeRoute(ctx, RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/products/MF-PRO", Client: "203.0.113.9"})
	}
}

// What a decision costs may grow with the rules of a service only by a
// comparison each: a refusal must not be a cheap way to keep the control
// plane busy.
func TestManyRulesDoNotMakeADecisionAllocate(t *testing.T) {
	allocs := func(rules int) float64 {
		e := engine(t)
		for i := range rules {
			a := *e.Set.Access[0]
			a.Spec.Service, a.Spec.Principals = "orders-broker", []string{fmt.Sprintf("group:team-%d", i)}
			e.Set.Access = append(e.Set.Access, &a)
		}
		id := dba()
		return testing.AllocsPerRun(20, func() {
			want(t, e.EvaluateAccess(AccessRequest{Identity: id, Service: "orders-broker", Purpose: "incident"}), false, ReasonNoPolicy, "")
		})
	}
	if few, many := allocs(1), allocs(5000); many > few {
		t.Errorf("%v allocations with 5,000 rules, %v with one", many, few)
	}
}
