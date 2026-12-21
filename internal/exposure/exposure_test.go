package exposure

import (
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/compile"
)

var now = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func input(t *testing.T, variant string) Input {
	t.Helper()
	res, err := compile.Source("workshop", "production", examples.Workshop(variant))
	if err != nil {
		t.Fatalf("%v %v", err, res.Issues)
	}
	return Input{Set: res.Set, Revision: 42, PolicyHash: res.Hash, Now: now, InventoriedSites: map[string]bool{"belgrade-dc": true}}
}

func find(r *Report, target string) *Path {
	for i := range r.Paths {
		if strings.Contains(r.Paths[i].Target, target) {
			return &r.Paths[i]
		}
	}
	return nil
}

// Before STIT a takeover of the web shop is a takeover of the database, the
// signing key and the payment token.
func TestBeforeTakeover(t *testing.T) {
	in := input(t, "before")
	r, err := Compute(in, "shop-public", ScenarioProcessTakeover, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"db:shop/orders", "db:shop/customers", "key:license-signing", "secret:payment-api-token"} {
		p := find(r, target)
		if p == nil || !p.Confirmed || p.Scope != "all" {
			t.Fatalf("%s: %+v", target, p)
		}
	}
	if p := find(r, "key:license-signing"); p.Severity != "critical" || !p.Bound.Unbounded {
		t.Fatalf("signing key: %+v", p)
	}
	if r.Paths[0].Severity != "critical" {
		t.Fatal("paths are not ordered by severity")
	}
	if p := find(r, "external:*.amazonaws.com"); p == nil || p.Severity != "high" {
		t.Fatalf("wildcard egress: %+v", p)
	}
	if p := find(r, "service:orders-db"); p == nil || p.Confirmed {
		t.Fatalf("network path to the database must be shown as possible: %+v", p)
	}
	if r.Coverage.Level != 0 && r.Coverage.Level != 1 {
		t.Fatalf("before state reached level %d", r.Coverage.Level)
	}
	if !strings.Contains(r.Worst, "no limit on scope") {
		t.Fatalf("worst: %s", r.Worst)
	}
}

// After STIT the same takeover reaches one named operation per confirmed
// purchase and one order of the current customer.
func TestTargetTakeover(t *testing.T) {
	in := input(t, "target")
	r, err := Compute(in, "shop-public", ScenarioProcessTakeover, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"db:shop", "key:license-signing", "secret:"} {
		if p := find(r, gone); p != nil {
			t.Fatalf("%s still reachable: %+v", gone, p)
		}
	}
	lic := find(r, "purchase via license-broker")
	if lic == nil || lic.Scope != "object" || lic.Bound.PerPrincipal != 5 || lic.Bound.PerTenant != 300 || !strings.Contains(lic.Bound.Summary, "one commitment per intent") {
		t.Fatalf("licence path: %+v", lic)
	}
	if lic.GrantedBy[0] != "OperationPolicy/issue-license" {
		t.Fatalf("granted by: %v", lic.GrantedBy)
	}
	var ord, mail *Path
	for i, p := range r.Paths {
		if p.Target != "order via orders-broker" {
			continue
		}
		if strings.HasPrefix(p.Hops[0].Detail, "mail.send") {
			mail = &r.Paths[i]
		} else {
			ord = &r.Paths[i]
		}
	}
	// It may have a message sent, once, and learns no address from it.
	if mail == nil || strings.Join(mail.Bound.Fields, ",") != "message_id,status" || !strings.Contains(mail.Bound.Summary, "one commitment per intent") {
		t.Fatalf("mail path: %+v", mail)
	}
	if ord == nil || ord.Bound.MaxRows != 1 || strings.Join(ord.Bound.Fields, ",") != "order_id,status,total,currency" || ord.Severity != "low" {
		t.Fatalf("order path: %+v", ord)
	}
	if p := find(r, "service:orders-db"); p != nil {
		t.Fatalf("database reachable from the web shop: %+v", p)
	}
	pay := find(r, "external:api.payments.example")
	if pay == nil || pay.Severity != "low" || pay.Bound.Unbounded {
		t.Fatalf("payment egress: %+v", pay)
	}
	if find(r, "responses:shop.workshop.example") == nil {
		t.Fatal("legitimate responses must remain visible as a channel")
	}
	// Nothing proves the sandbox yet, so that is listed as unknown.
	unknownSandbox := false
	for _, u := range r.Unknown {
		unknownSandbox = unknownSandbox || strings.Contains(u.What, "isolation of process shop-web")
	}
	if !unknownSandbox {
		t.Fatalf("missing sandbox evidence is not reported as unknown: %+v", r.Unknown)
	}
	// Restricting to one principal narrows the answer.
	staff, _ := Compute(in, "shop-public", ScenarioProcessTakeover, "role:analyst")
	if find(staff, "via license-broker") != nil {
		t.Fatal("principal filter ignored")
	}
}

func TestStolenAccount(t *testing.T) {
	in := input(t, "target")
	r, _ := Compute(in, "orders-db", ScenarioStolenAccount, "group:dba")
	p := find(r, "service:orders-db")
	if p == nil || p.Confirmed || !strings.Contains(p.Condition, "registered device") || p.Bound.SessionSecs != 1800 {
		t.Fatalf("dba path: %+v", p)
	}
	// Contractors are stopped by a mandatory deny even if a rule named them.
	if r2, _ := Compute(in, "orders-db", ScenarioStolenAccount, "group:contractors"); len(r2.Paths) != 0 {
		t.Fatalf("contractor paths: %+v", r2.Paths)
	}
	before := input(t, "before")
	r3, _ := Compute(before, "admin-ssh", ScenarioStolenAccount, "group:contractors")
	if p := find(r3, "service:admin-ssh"); p == nil || !p.Confirmed || p.Bound.SessionSecs != 43200 {
		t.Fatalf("before: a stolen contractor password opens ssh for 12h: %+v", p)
	}
	if r4, _ := Compute(in, "orders-db", ScenarioStolenAccount, ""); len(r4.Unknown) == 0 {
		t.Fatal("missing principal not reported")
	}
	if _, err := Compute(in, "nope", "", ""); err == nil {
		t.Fatal("unknown service accepted")
	}
}

func ev(subject, claim, hash, image string, passed bool, at time.Time) Evidence {
	return Evidence{Subject: subject, Claim: claim, Passed: passed, Active: true, PolicyHash: hash, ImageDigest: image, Source: "test", CollectedAt: at, ExpiresAt: at.Add(24 * time.Hour)}
}

func TestCoverageLevels(t *testing.T) {
	in := input(t, "target")
	img := in.Set.Workloads["shop-web"].Spec.ImageDigest
	level := func() int { return CoverageOf(in, "shop-public").Level }

	// A public service with a route policy but no proof of containment.
	if l := level(); l != 1 {
		t.Fatalf("no evidence: level %d", l)
	}
	in.Evidence = []Evidence{ev("shop-web", ClaimSandboxIsolation, in.PolicyHash, img, true, now.Add(-time.Hour))}
	if l := level(); l != 3 {
		t.Fatalf("sandbox proven and operations brokered: level %d, checks %+v", l, CoverageOf(in, "shop-public").Checks)
	}
	in.Evidence = append(in.Evidence, ev("shop-public", ClaimRecoveryTest, in.PolicyHash, "", true, now.Add(-2*time.Hour)), ev("shop-public", ClaimIndependentReview, in.PolicyHash, img, true, now.Add(-3*time.Hour)))
	c := CoverageOf(in, "shop-public")
	if c.Level != 4 || c.Name != "Proven resilience" || c.EvidenceAge != "3h0m0s" {
		t.Fatalf("full evidence: %+v", c)
	}

	// A new image invalidates the proof for the old one.
	old := in.Set.Workloads["shop-web"].Spec.ImageDigest
	in.Set.Workloads["shop-web"].Spec.ImageDigest = "sha256:" + strings.Repeat("9", 64)
	c = CoverageOf(in, "shop-public")
	if c.Level != 1 {
		t.Fatalf("image changed: level %d", c.Level)
	}
	stale := false
	for _, ch := range c.Checks {
		stale = stale || ch.Status == "stale"
	}
	if !stale {
		t.Fatal("old evidence not reported as stale")
	}
	in.Set.Workloads["shop-web"].Spec.ImageDigest = old

	// A new policy revision invalidates it too.
	in.PolicyHash = "sha256:different"
	if l := level(); l != 1 {
		t.Fatalf("policy changed: level %d", l)
	}
	in = input(t, "target")
	// Expired evidence does not count; failed evidence does not count.
	in.Evidence = []Evidence{ev("shop-web", ClaimSandboxIsolation, in.PolicyHash, img, true, now.Add(-48*time.Hour))}
	if l := level(); l != 1 {
		t.Fatalf("expired evidence: level %d", l)
	}
	in.Evidence = []Evidence{ev("shop-web", ClaimSandboxIsolation, in.PolicyHash, img, false, now)}
	if l := level(); l != 1 {
		t.Fatalf("failed evidence: level %d", l)
	}

	// Private service: level 1 needs the closed direct path to be proven.
	if c := CoverageOf(in, "orders-db"); c.Level != 0 {
		t.Fatalf("private service without proof: %d", c.Level)
	}
	fp := NetworkFingerprint(in.Set.Services["orders-db"])
	path := func(claim string) Evidence {
		e := ev("orders-db", claim, "", "", true, now)
		e.Network = fp
		return e
	}
	// IPv4 and IPv6 are proven, the private segment was never tested: the
	// service does not get the protection mark.
	in.Evidence = []Evidence{path(ClaimPathIPv4), path(ClaimPathIPv6)}
	c = CoverageOf(in, "orders-db")
	if c.Level != 0 {
		t.Fatalf("unverified segment got a protection level: %+v", c)
	}
	unknownSegment := false
	for _, ch := range c.Checks {
		unknownSegment = unknownSegment || (strings.Contains(ch.Name, "private segment") && ch.Status == "unknown")
	}
	if !unknownSegment {
		t.Fatalf("the untested segment is not shown as unknown: %+v", c.Checks)
	}
	in.Evidence = append(in.Evidence, path(ClaimPathSegment))
	if c := CoverageOf(in, "orders-db"); c.Level != 1 || c.Residual != "Abuse of a legitimate session" {
		t.Fatalf("private service with proof: %+v", c)
	}
	// The service moves to another address: the old proof says nothing.
	in.Set.Services["orders-db"].Spec.Destination = "10.0.4.99:5432"
	if c := CoverageOf(in, "orders-db"); c.Level != 0 {
		t.Fatalf("evidence survived a network change: %+v", c)
	}

	// The before state cannot pass level 2 whatever evidence exists.
	before := input(t, "before")
	bimg := before.Set.Workloads["shop-web"].Spec.ImageDigest
	before.Evidence = []Evidence{ev("shop-web", ClaimSandboxIsolation, before.PolicyHash, bimg, true, now)}
	if c := CoverageOf(before, "shop-public"); c.Level != 0 {
		t.Fatalf("before state (no route policy): level %d", c.Level)
	}
}

func TestFindingsAndUnverifiedSites(t *testing.T) {
	in := input(t, "target")
	in.InventoriedSites = map[string]bool{}
	in.Findings = []Finding{
		{ID: "f-1", Kind: "direct-listener", Subject: "orders-db", Detail: "postgres listens on 0.0.0.0:5432"},
		{ID: "f-2", Kind: "unapproved-dependency", Subject: "orders-db", Detail: "orders-db → 10.0.9.9:6379"},
	}
	r, _ := Compute(in, "orders-db", ScenarioStolenAccount, "group:dba")
	p := find(r, "service:orders-db")
	bypass := false
	for _, path := range r.Paths {
		bypass = bypass || (path.Hops[0].Via == "listener" && !path.Confirmed)
	}
	if p == nil || !bypass {
		t.Fatalf("direct listener not shown as possible bypass: %+v", r.Paths)
	}
	var sawDep, sawSite bool
	for _, u := range r.Unknown {
		sawDep = sawDep || strings.Contains(u.What, "10.0.9.9")
		sawSite = sawSite || strings.Contains(u.What, "site belgrade-dc")
	}
	if !sawDep || !sawSite {
		t.Fatalf("unknowns: %+v", r.Unknown)
	}
}
