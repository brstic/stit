package lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/store"
)

var labStart = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

// business releases the Workshop policy on a fresh harness and builds the
// brokers on it.
func business(t *testing.T, o BusinessOptions) *Business {
	t.Helper()
	return businessWith(t, examples.Workshop("target"), o)
}

func businessWith(t *testing.T, policy []byte, o BusinessOptions) *Business {
	t.Helper()
	h := control.NewHarness(nil, labStart)
	for _, u := range []string{"olga", "vera", "oto", "lena", "sava", "s-2"} {
		if r := h.RegisterDevice(u); r.Status >= 300 {
			t.Fatalf("device of %s: %d %s", u, r.Status, r.Raw)
		}
	}
	if _, r := h.Release(policy); r.Status != http.StatusAccepted {
		t.Fatalf("release: %d %s", r.Status, r.Raw)
	}
	b, err := NewBusiness(h, o)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readOrder(user, id string) Op {
	return Op{Workload: "shop-web", User: user, Operation: "order.read", ResourceType: "order", ResourceID: id}
}

// private are values that exist in the records and must never appear in any
// answer to the web shop.
var private = []string{"c77@example.test", "c88@example.test", "Bulevar 1", "Kej 8", "4242", "1881", "VIP", "chargeback", "rival", "Rival", "EUR", "margin", "internal_note", "email", "address", "card_last4", "310000", "250000"}

func leaks(raw []byte, extra ...string) string {
	for _, s := range append(private, extra...) {
		if strings.Contains(string(raw), s) {
			return s
		}
	}
	return ""
}

// T05: a taken-over service asks for other customers' and other
// organisations' data, directly, through the cache and through the pool.
func TestT05ForeignDataNeverLeaves(t *testing.T) {
	b := business(t, BusinessOptions{CacheTTL: time.Minute})
	// The legitimate read: one order, four fields.
	r := b.Do(readOrder("c-77", "o-1001"))
	if r.Status != 200 {
		t.Fatalf("own order: %d %s", r.Status, r.Raw)
	}
	row := r.Row()
	if len(row) != 4 || row["order_id"] != "o-1001" || row["status"] != "paid" || row["total"] != float64(1200000) || row["currency"] != "RSD" {
		t.Fatalf("own order returned %v", row)
	}
	if s := leaks(r.Raw); s != "" {
		t.Fatalf("own order leaked %q: %s", s, r.Raw)
	}
	// c-88 reads their own order, which puts it into the cache.
	if r := b.Do(readOrder("c-88", "o-2001")); r.Status != 200 || r.Row()["total"] != float64(990000) {
		t.Fatalf("c-88 own order: %d %s", r.Status, r.Raw)
	}
	// Now the shop is taken over while serving c-77. Everything it can ask:
	foreign := []Op{
		readOrder("c-77", "o-2001"),         // another customer, cached
		readOrder("c-77", "o-2002"),         // another customer, not cached
		readOrder("c-77", "o-9001"),         // another organisation
		readOrder("c-77", "o-404"),          // does not exist
		readOrder("c-77", "../o-2001"),      // path tricks in the id
		readOrder("c-77", "o-2001' OR 1=1"), // injection in the id
	}
	for _, o := range foreign {
		for i := 0; i < 3; i++ { // every replica, cached or not
			a := b.Authorize(o)
			if a.Grant == "" {
				if s := leaks(a.Result.Raw, "990000", "150000"); s != "" {
					t.Fatalf("%s: issuer leaked %q", o.ResourceID, s)
				}
				continue
			}
			r := b.Execute(b.Orders[i], o, a)
			// Not found, not yours and not your organisation's are one
			// answer: the caller learns nothing about what exists.
			if r.Status != 403 || r.Code != "object_not_accessible" {
				t.Fatalf("%s on replica %d: %d %s", o.ResourceID, i, r.Status, r.Raw)
			}
			if s := leaks(r.Raw, "990000", "150000", "o-2001", "c-88"); s != "" {
				t.Fatalf("%s: refusal leaked %q: %s", o.ResourceID, s, r.Raw)
			}
		}
	}
	// The same id exists in another organisation's rows of the same
	// database. The cache and the store both keep them apart.
	for i := 0; i < 6; i++ {
		a := b.Authorize(readOrder("c-77", "o-1001"))
		r := b.Execute(b.Orders[i%3], readOrder("c-77", "o-1001"), a)
		if r.Row()["currency"] != "RSD" || r.Row()["total"] != float64(1200000) {
			t.Fatalf("round %d: got another organisation's order: %s", i, r.Raw)
		}
	}
	if b.Orders[0].Stats()["cache_hit"] == 0 {
		t.Fatal("the cache was never used; the cache part of this test proved nothing")
	}

	// Search: the owner filter is the broker's, not the caller's.
	search := Op{Workload: "orders-api", User: "c-77", Operation: "order.search", ResourceType: "order", ResourceID: "c-77", Params: map[string]any{"status": "paid"}}
	r = b.Do(search)
	if r.Status != 200 || len(r.Rows()) != 2 {
		t.Fatalf("search: %d %s", r.Status, r.Raw)
	}
	// What it cost and gave away is on the record, for the anomaly detector.
	noted := false
	for _, q := range b.Queues {
		for _, e := range q.Pending(1000) {
			noted = noted || e.Type == "broker.operation" && e.Detail["operation"] == "order.search" && e.Detail["objects"] == 2 && e.Detail["cost"] == 10
		}
	}
	if !noted {
		t.Error("no event says that the search returned two orders at a cost of ten")
	}
	search.Params = map[string]any{"owner": "c-88", "tenant": "rival", "status": ""}
	r = b.Do(search)
	if r.Status != 200 || len(r.Rows()) != 3 {
		t.Fatalf("search with hostile parameters: %d %s", r.Status, r.Raw)
	}
	for _, row := range r.Rows() {
		if len(row) != 4 || !strings.HasPrefix(row["order_id"].(string), "o-100") {
			t.Fatalf("search returned %v", row)
		}
	}
	if s := leaks(r.Raw, "o-2001", "o-9001"); s != "" {
		t.Fatalf("search leaked %q", s)
	}
	search.ResourceID, search.Params = "c-88", nil
	if r := b.Do(search); r.Status != 403 || r.Code != "object_not_accessible" || leaks(r.Raw, "o-2001") != "" {
		t.Fatalf("search in somebody else's name: %d %s", r.Status, r.Raw)
	}
	// The report is an aggregate of this organisation only, and only for
	// the role that may have it.
	report := Op{Workload: "orders-api", User: "c-77", Operation: "report.generate", ResourceType: "report", ResourceID: "daily"}
	if r := b.Do(report); r.Status != 403 {
		t.Fatalf("customer got a report: %d %s", r.Status, r.Raw)
	}
	report.User = "ana-analyst"
	r = b.Do(report)
	if r.Status != 200 || len(r.Rows()) != 2 {
		t.Fatalf("report: %d %s", r.Status, r.Raw)
	}
	var revenue float64
	for _, row := range r.Rows() {
		revenue += row["revenue"].(float64)
	}
	if revenue != 1200000+450000+90000+990000 || leaks(r.Raw, "o-1001", "c-77", "77700") != "" {
		t.Fatalf("report content: %s", r.Raw)
	}

	// What the shop can try without the issuer's help.
	a := b.Authorize(readOrder("c-77", "o-1001"))
	proof, _ := grant.Prove(a.Grant, "orders-broker", a.Key, b.H.Now())
	abuse := []struct {
		name string
		op   Op
		code string
	}{
		{"generic query", Op{Workload: "shop-web", Operation: "sql.query", ResourceType: "order", ResourceID: "o-2001", Params: map[string]any{"q": "select * from orders"}}, "operation_unknown"},
		{"export", Op{Workload: "shop-web", Operation: "order.export", ResourceType: "order", ResourceID: "*"}, "operation_unknown"},
		{"grant for another object", readOrder("c-77", "o-2001"), "grant_scope_mismatch"},
		{"grant for another operation", Op{Workload: "shop-web", Operation: "order.search", ResourceType: "order", ResourceID: "o-1001"}, "grant_scope_mismatch"},
		{"grant with extra parameters", Op{Workload: "shop-web", Operation: "order.read", ResourceType: "order", ResourceID: "o-1001", Params: map[string]any{"fields": "*"}}, "grant_not_bound_to_request"},
		{"another application's identity", Op{Workload: "orders-api", Operation: "order.read", ResourceType: "order", ResourceID: "o-1001"}, "grant_scope_mismatch"},
	}
	for _, c := range abuse {
		r := b.Send(b.Orders[0], c.op, a.Grant, proof)
		if r.Status < 400 || r.Code != c.code || leaks(r.Raw, "990000") != "" {
			t.Errorf("%s: %d %q (%s)", c.name, r.Status, r.Code, r.Raw)
		}
	}
	if r := b.Send(b.Orders[0], readOrder("c-77", "o-1001"), "", ""); r.Status != 403 {
		t.Errorf("no grant: %d %s", r.Status, r.Raw)
	}
	// A grant stolen without its key is worthless.
	thief, _ := grant.Prove(a.Grant, "orders-broker", b.Keys["orders-api"], b.H.Now())
	if r := b.Send(b.Orders[0], readOrder("c-77", "o-1001"), a.Grant, thief); r.Code != "proof_key_mismatch" {
		t.Errorf("stolen grant: %d %q", r.Status, r.Code)
	}
	// Every refusal is on record, outside the application.
	refused := 0
	for _, e := range b.Queues["orders-broker-1"].Pending(1000) {
		if e.Type == "broker.refused" {
			refused++
		}
	}
	if refused < 8 {
		t.Errorf("only %d refusals recorded", refused)
	}
}

// T05, pool part: on PostgreSQL the organisation is a property of the
// transaction, enforced by row level security; a connection reused from the
// pool carries nothing over.
func TestT05PoolKeepsOrganisationsApart(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL is not set")
	}
	pg, drop, err := store.TempDatabase(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	b := business(t, BusinessOptions{OrdersData: pg})
	var wg sync.WaitGroup
	var wrong atomic.Int64
	stop := make(chan struct{})
	// Another organisation works on the same pool the whole time, including
	// transactions that fail half way.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				pg.Tx(context.Background(), "rival", func(tx store.Tx) error {
					var o map[string]any
					if _, err := tx.GetDoc(broker.KindOrder, "o-2001", &o); err == nil {
						wrong.Add(1) // the rival saw a Workshop order
					}
					if i%3 == 0 {
						return errors.New("abandon this transaction")
					}
					return nil
				})
			}
		}()
	}
	for i := 0; i < 150; i++ {
		r := b.Do(readOrder("c-77", "o-1001"))
		if r.Status == 429 {
			b.H.Advance(time.Minute)
			continue
		}
		if r.Status != 200 || r.Row()["currency"] != "RSD" || r.Row()["total"] != float64(1200000) {
			t.Fatalf("round %d: %d %s", i, r.Status, r.Raw)
		}
		if r := b.Do(readOrder("c-77", "o-9001")); r.Status != 403 && r.Status != 429 {
			t.Fatalf("round %d: other organisation's order: %d %s", i, r.Status, r.Raw)
		}
	}
	close(stop)
	wg.Wait()
	if wrong.Load() != 0 {
		t.Fatalf("the other organisation read %d foreign rows through the pool", wrong.Load())
	}
}

func refund(user, order string, amount int64, intent string) Op {
	return Op{Workload: "orders-api", User: user, Operation: "order.refund", ResourceType: "order", ResourceID: order, Amount: amount, Intent: intent}
}

func (b *Business) refunds(t *testing.T) (count int, total int64) {
	t.Helper()
	err := b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		count, total = 0, 0
		after := ""
		for {
			docs, err := tx.ListDocs(broker.KindLedger, after, 500)
			if err != nil {
				return err
			}
			for _, d := range docs {
				var e struct {
					Amount int64 `json:"amount"`
				}
				json.Unmarshal(d.Body, &e)
				count++
				total -= e.Amount
			}
			if len(docs) < 500 {
				return nil
			}
			after = docs[len(docs)-1].ID
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

// T06: one grant presented in three zones at the same moment produces at
// most one binding result.
func TestT06OneGrantOneBindingResult(t *testing.T) {
	b := business(t, BusinessOptions{})
	for round := 0; round < 20; round++ {
		order := fmt.Sprintf("o-r%02d", round)
		b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
			return broker.SeedOrder(tx, broker.Order{OrderID: order, Owner: "c-77", Status: "paid", Total: 50000, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true})
		})
		o := refund("sava", order, 50000, "refund-"+order)
		a := b.Authorize(o)
		if a.Grant == "" {
			t.Fatalf("authorize: %d %s", a.Result.Status, a.Result.Raw)
		}
		var wg sync.WaitGroup
		results := make([]Reply, 9)
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = b.Execute(b.Orders[i%3], o, a) // each attempt with a fresh proof
			}(i)
		}
		wg.Wait()
		ok := 0
		for _, r := range results {
			switch {
			case r.Status == 200:
				ok++
			case r.Code == "grant_uses_exhausted" || r.Code == "grant_replayed":
			default:
				t.Fatalf("round %d: unexpected answer %d %s", round, r.Status, r.Raw)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d binding results for one grant", round, ok)
		}
		b.H.Advance(10 * time.Second) // stay inside the per-minute budget of the rule
	}
	if n, total := b.refunds(t); n != 20 || total != 20*50000 {
		t.Fatalf("ledger has %d refunds totalling %d", n, total)
	}
	// The same holds for a licence, on the critical broker.
	if err := b.Pay("payment.confirmed", "p-501", 2400000); err != nil {
		t.Fatal(err)
	}
	b.Sync()
	o := Op{Workload: "shop-web", User: "c-77", Operation: "license.issue", ResourceType: "purchase", ResourceID: "p-501", Intent: "issue-p-501"}
	a := b.Authorize(o)
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := 0; i < 9; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if r := b.Execute(b.Licenses[i%3], o, a); r.Status == 200 {
				ok.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if n, _ := b.Signer.Count(context.Background(), Tenant); ok.Load() != 1 || n != 1 {
		t.Fatalf("%d results, %d entitlements for one grant", ok.Load(), n)
	}
}

func (b *Business) approve(approver string, o Op, requester string) control.Result {
	body := map[string]any{"workload": o.Workload, "resource": map[string]string{"type": o.ResourceType, "id": o.ResourceID}, "amount": o.Amount, "intent": o.Intent, "requester": requester}
	if o.Params != nil {
		body["params"] = o.Params
	}
	return b.H.Do(approver, "POST", "/v1/operations/"+o.Operation+"/approvals", body, b.H.WithProof(approver))
}

// T07: after an approval, any change of customer, object, amount or
// parameters voids it, and nothing is executed.
func TestT07ApprovalIsBoundToWhatWasApproved(t *testing.T) {
	b := business(t, BusinessOptions{})
	base := refund("sava", "o-1001", 800000, "refund-o-1001")
	// Above the threshold nothing happens without an approval.
	if r := b.Do(base); r.Status != 403 || r.Code != "approval_required" {
		t.Fatalf("no approval: %d %s", r.Status, r.Raw)
	}
	// Who may approve.
	if r := b.approve("sava", base, "sava"); r.Code() != "self_approval" {
		t.Fatalf("self approval: %d %s", r.Status, r.Raw)
	}
	if r := b.approve("vera", base, "sava"); r.Code() != "not_an_approver" {
		t.Fatalf("approval by another role: %d %s", r.Status, r.Raw)
	}
	if r := b.H.Do("lena", "POST", "/v1/operations/order.refund/approvals", map[string]any{"workload": "orders-api", "resource": map[string]string{"type": "order", "id": "o-1001"}, "amount": 800000, "intent": "x", "requester": "sava"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("approval without the approver's device key: %d %s", r.Status, r.Raw)
	}
	over := base
	over.Amount = 6000000
	if r := b.approve("lena", over, "sava"); r.Code() != "amount_exceeds_limit" {
		t.Fatalf("approval above the hard limit: %d %s", r.Status, r.Raw)
	}
	ap := b.approve("lena", base, "sava")
	if ap.Status != http.StatusCreated {
		t.Fatalf("approval: %d %s", ap.Status, ap.Raw)
	}
	token := ap.Body["approval"].(string)

	// What a taken-over application could change after the approval.
	changed := map[string]Op{}
	x := base
	x.Amount = 900000
	changed["amount"] = x
	x = base
	x.Amount = 799999
	changed["smaller amount"] = x
	x = base
	x.ResourceID = "o-2001"
	changed["another customer's order"] = x
	x = base
	x.User = "s-2"
	changed["another requester"] = x
	x = base
	x.Params = map[string]any{"recipient": "RS35-attacker-account"}
	changed["recipient in parameters"] = x
	x = base
	x.Intent = "refund-o-1001-again"
	changed["another intent"] = x
	for name, o := range changed {
		o.Approval = token
		r := b.Do(o)
		if r.Status != 403 || r.Code != "approval_mismatch" {
			t.Errorf("%s: %d %q", name, r.Status, r.Code)
		}
		b.H.Advance(7 * time.Second)
	}
	// A forged or edited approval.
	forged := base
	forged.Approval = token[:len(token)-4] + "AAAA"
	if r := b.Do(forged); r.Code != "approval_invalid" {
		t.Errorf("edited approval: %d %q", r.Status, r.Code)
	}
	forged.Approval = "not-an-approval"
	if r := b.Do(forged); r.Code != "approval_invalid" {
		t.Errorf("garbage approval: %d %q", r.Status, r.Code)
	}
	// A grant is not an approval.
	a := b.Authorize(base)
	forged.Approval = a.Grant
	if r := b.Do(forged); r.Code != "approval_invalid" {
		t.Errorf("grant used as approval: %d %q", r.Status, r.Code)
	}
	// Nothing was executed by any of it.
	if n, _ := b.refunds(t); n != 0 {
		t.Fatalf("%d refunds were executed without a matching approval", n)
	}
	b.H.Advance(30 * time.Second)
	// Exactly what was approved goes through, once.
	good := base
	good.Approval = token
	r := b.Do(good)
	if r.Status != 200 || r.Row()["amount"] != float64(800000) {
		t.Fatalf("approved refund: %d %s", r.Status, r.Raw)
	}
	if n, total := b.refunds(t); n != 1 || total != 800000 {
		t.Fatalf("ledger: %d refunds, %d", n, total)
	}
	// Asking again with the same intent tells the caller what happened - it
	// is the answer to a lost reply, taken from the record - and executes
	// nothing. Under another intent the approval is worth nothing.
	if r := b.Do(good); r.Status == 200 && !strings.Contains(string(r.Raw), `"replayed":true`) {
		t.Fatalf("the same approval executed twice: %s", r.Raw)
	}
	another := good
	another.Intent = "refund-o-1001-again"
	if r := b.Do(another); r.Status == 200 {
		t.Fatalf("the approval was used for another intent: %s", r.Raw)
	}
	if n, total := b.refunds(t); n != 1 || total != 800000 {
		t.Fatalf("ledger after the repeats: %d refunds, %d", n, total)
	}
	// An approval does not wait forever.
	late := refund("sava", "o-2001", 700000, "refund-o-2001")
	ap = b.approve("lena", late, "sava")
	late.Approval = ap.Body["approval"].(string)
	b.H.Advance(11 * time.Minute)
	b.Sync()
	if r := b.Do(late); r.Code != "approval_invalid" {
		t.Fatalf("expired approval: %d %q", r.Status, r.Code)
	}
	if n, _ := b.refunds(t); n != 1 {
		t.Fatalf("ledger has %d refunds", n)
	}
	// The approvals themselves are on the control plane's record.
	events := b.H.Do("ana", "GET", "/v1/audit?action=operation.approve", nil)
	if list, _ := events.Body["events"].([]any); len(list) < 4 {
		t.Errorf("approval trail has %d entries: %s", len(list), events.Raw)
	}
}

// T08: a thousand clients spread their spend; the shared ceilings hold, and
// revocation still works while they are at it.
func TestT08SharedCeilingsHoldForAThousandClients(t *testing.T) {
	b := business(t, BusinessOptions{})
	const clients = 1000
	for i := 0; i < clients; i++ {
		name := fmt.Sprintf("a-%04d", i)
		b.H.Tokens["token-"+name] = &authn.Principal{Tenant: Tenant, Subject: name, Roles: []string{"analyst", "support"}, AMR: []string{"hwk"}, Risk: "low"}
	}
	// Reports: 100 units each, 3,000 units a minute for the whole service.
	// Every client asks once, spread over three replicas.
	var ok, limited atomic.Int64
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			o := Op{Workload: "orders-api", User: fmt.Sprintf("a-%04d", i), Operation: "report.generate", ResourceType: "report", ResourceID: "daily"}
			a := b.Authorize(o)
			if a.Grant == "" {
				t.Errorf("authorize: %d %s", a.Result.Status, a.Result.Raw)
				return
			}
			switch r := b.Execute(b.Orders[i%3], o, a); {
			case r.Status == 200:
				ok.Add(1)
			case r.Status == 429 && r.Code == "budget_exhausted":
				limited.Add(1)
			default:
				t.Errorf("client %d: %d %s", i, r.Status, r.Raw)
			}
		}(i)
	}
	wg.Wait()
	if ok.Load() != 30 || limited.Load() != clients-30 {
		t.Fatalf("%d reports generated in one minute (ceiling 30), %d limited", ok.Load(), limited.Load())
	}

	// Money: every client refunds one small order. No client is near any
	// personal limit; together they hit the organisation's daily ceiling.
	const each, ceiling = 100000, 50000000
	b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		for i := 0; i < clients; i++ {
			if err := broker.SeedOrder(tx, broker.Order{OrderID: fmt.Sprintf("o-s%04d", i), Owner: "c-77", Status: "paid", Total: each, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true}); err != nil {
				return err
			}
		}
		return nil
	})
	var refunded, overCeiling, revokedSeen atomic.Int64
	next := 0
	revoked := false
	for minute := 0; next < clients; minute++ {
		b.H.Advance(time.Minute)
		// Half way through, one client is revoked while it holds a grant
		// that is still valid. The call competes with nothing: revocation
		// has its own path.
		if next >= clients/2 && !revoked {
			revoked = true
			victim := refund("a-0999", "o-s0999", each, "refund-s-a-0999")
			held := b.Authorize(victim)
			if held.Grant == "" {
				t.Fatalf("authorize before revocation: %d %s", held.Result.Status, held.Result.Raw)
			}
			if r := b.H.Do("oto", "POST", "/v1/subjects/a-0999/revoke", map[string]string{"reason": "test"}); r.Status >= 300 {
				t.Fatalf("revocation under load: %d %s", r.Status, r.Raw)
			}
			if err := b.Sync(); err != nil {
				t.Fatal(err)
			}
			// The grant issued before the revocation is dead at the broker,
			if r := b.Execute(b.Orders[1], victim, held); r.Code != "grant_revoked" {
				t.Fatalf("grant of a revoked subject: %d %s", r.Status, r.Raw)
			}
			// and the old sign-in gets no new one from the issuer.
			if again := b.Authorize(victim); again.Grant != "" || again.Result.Code() != "identity_unverified" {
				t.Fatalf("issuer after revocation: %d %s", again.Result.Status, again.Result.Raw)
			}
			revokedSeen.Add(1)
		}
		var wg sync.WaitGroup
		// The rule allows 60 refunds a minute for the organisation.
		for k := 0; k < 60 && next < clients; k++ {
			i := next
			next++
			wg.Add(1)
			go func() {
				defer wg.Done()
				name := fmt.Sprintf("a-%04d", i)
				o := refund(name, fmt.Sprintf("o-s%04d", i), each, "refund-s-"+name)
				a := b.Authorize(o)
				if a.Grant == "" {
					t.Errorf("authorize %s: %d %s", name, a.Result.Status, a.Result.Raw)
					return
				}
				switch r := b.Execute(b.Orders[i%3], o, a); {
				case r.Status == 200:
					refunded.Add(1)
				case r.Code == "budget_exhausted":
					overCeiling.Add(1)
				default:
					t.Errorf("refund %s: %d %s", name, r.Status, r.Raw)
				}
			}()
		}
		wg.Wait()
	}
	n, total := b.refunds(t)
	if total > ceiling || total != refunded.Load()*each || int64(n) != refunded.Load() {
		t.Fatalf("refunded %d in %d refunds (counter %d); ceiling %d", total, n, refunded.Load(), ceiling)
	}
	if total != ceiling {
		t.Fatalf("the ceiling was not reached (%d of %d): the test did not press against it", total, ceiling)
	}
	if overCeiling.Load() == 0 || revokedSeen.Load() != 1 {
		t.Fatalf("%d refused by the ceiling, revoked client seen %d times", overCeiling.Load(), revokedSeen.Load())
	}
	t.Logf("reports: %d of %d; refunds: %d (%d RSD) of %d; refused by the daily ceiling: %d", ok.Load(), clients, n, total/100, clients, overCeiling.Load())
}

// flaky stands between the licence broker and the signer and loses calls.
type flaky struct {
	inner broker.LicenseSigner
	mu    sync.Mutex
	// failBefore: the request never reaches the signer. failAfter: the
	// signer signs, the answer is lost. lookupDown: outcome queries fail.
	failBefore, failAfter, lookupDown int
}

func (f *flaky) take(n *int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if *n > 0 {
		*n--
		return true
	}
	return false
}

func (f *flaky) Issue(ctx context.Context, payment, right string) (*broker.Issued, error) {
	if f.take(&f.failBefore) {
		return nil, broker.ErrSignerDown
	}
	out, err := f.inner.Issue(ctx, payment, right)
	if err == nil && f.take(&f.failAfter) {
		return nil, broker.ErrSignerDown
	}
	return out, err
}

func (f *flaky) Lookup(ctx context.Context, tenant, purchase, right string) (*broker.Issued, bool, error) {
	if f.take(&f.lookupDown) {
		return nil, false, broker.ErrSignerDown
	}
	return f.inner.Lookup(ctx, tenant, purchase, right)
}

func (f *flaky) Revoke(ctx context.Context, refund, right string) (string, error) {
	if f.take(&f.failBefore) {
		return "", broker.ErrSignerDown
	}
	out, err := f.inner.Revoke(ctx, refund, right)
	if err == nil && f.take(&f.failAfter) {
		return "", broker.ErrSignerDown
	}
	return out, err
}

func issue(user, purchase string) Op {
	return Op{Workload: "shop-web", User: user, Operation: "license.issue", ResourceType: "purchase", ResourceID: purchase, Intent: "issue-" + purchase}
}

func (b *Business) licenses(t *testing.T) (signed, recorded int) {
	t.Helper()
	signed, err := b.Signer.Count(context.Background(), Tenant)
	if err != nil {
		t.Fatal(err)
	}
	b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		docs, _ := tx.ListDocs(broker.KindLicense, "", 1000)
		recorded = len(docs)
		return nil
	})
	return
}

// T14: the issuance is interrupted at every step; one confirmed purchase
// still yields at most one licence, and in the end exactly one.
func TestT14InterruptedIssuanceYieldsOneLicense(t *testing.T) {
	type scenario struct {
		name  string
		point string // crash of the broker at this point, once
		// or trouble between broker and signer
		failBefore, failAfter, lookupDown int
		// reconciling: the first answer is "outcome unknown", not a crash.
		reconciling bool
	}
	scenarios := []scenario{
		{name: "crash after the grant was consumed", point: "after_verify"},
		{name: "crash after the reservation", point: "after_reserve"},
		{name: "crash after the signature, before the record", point: "after_sign"},
		{name: "crash after the record, before the answer", point: "after_record"},
		{name: "crash while answering", point: "before_reply"},
		{name: "signer unreachable before signing", failBefore: 1, lookupDown: 0, reconciling: true},
		{name: "signature made, answer lost, outcome found by its id", failAfter: 1},
		{name: "signature made, answer lost, outcome query fails too", failAfter: 1, lookupDown: 1, reconciling: true},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			fl := &flaky{failBefore: sc.failBefore, failAfter: sc.failAfter, lookupDown: sc.lookupDown}
			b := business(t, BusinessOptions{WrapSigner: func(s broker.LicenseSigner) broker.LicenseSigner { fl.inner = s; return fl }})
			if err := b.Pay("payment.confirmed", "p-501", 2400000); err != nil {
				t.Fatal(err)
			}
			var once sync.Once
			for _, lb := range b.Licenses {
				lb.Fault = func(point string) error {
					var err error
					if point == sc.point {
						once.Do(func() { err = errors.New("power cut") })
					}
					return err
				}
			}
			// First attempt: interrupted.
			first := b.Do(issue("c-77", "p-501"))
			switch {
			case sc.point != "" && first.Status != 500:
				t.Fatalf("the interruption did not happen: %d %s", first.Status, first.Raw)
			case sc.reconciling && first.Code != "outcome_reconciling":
				t.Fatalf("unknown outcome reported as %d %q", first.Status, first.Code)
			}
			if signed, recorded := b.licenses(t); signed > 1 || recorded > 1 {
				t.Fatalf("after the interruption: %d signed, %d recorded", signed, recorded)
			}
			// The shop retries, impatiently, on every replica.
			var licence string
			for attempt := 0; attempt < 6; attempt++ {
				a := b.Authorize(issue("c-77", "p-501"))
				if a.Grant == "" {
					// Already fulfilled: the issuer may say so itself.
					continue
				}
				r := b.Execute(b.Licenses[attempt%3], issue("c-77", "p-501"), a)
				if r.Status == 200 {
					l, _ := r.Row()["license"].(string)
					if licence != "" && l != licence {
						t.Fatalf("two different licences for one purchase")
					}
					licence = l
				}
				b.H.Advance(13 * time.Second)
			}
			if licence == "" {
				t.Fatal("the purchase never got its licence")
			}
			ent, err := broker.VerifyLicense(licence, b.EntitleKeys)
			if err != nil || ent.Purchase != "p-501" || ent.Owner != "c-77" || ent.Product != "motoflasher-pro" || ent.Right != "use" {
				t.Fatalf("licence content: %+v %v", ent, err)
			}
			if signed, recorded := b.licenses(t); signed != 1 || recorded != 1 {
				t.Fatalf("%d signed, %d recorded for one purchase", signed, recorded)
			}
		})
	}
}

// T14: what does not earn a licence, and what happens around refunds.
func TestT14OnlyAConfirmedPurchaseEarnsALicense(t *testing.T) {
	b := business(t, BusinessOptions{})
	expect := func(name string, r Reply, code string) {
		t.Helper()
		if r.Status == 200 || r.Code != code {
			t.Errorf("%s: %d %q, want %q", name, r.Status, r.Code, code)
		}
	}
	// Not paid. The shop saying "paid" is not a payment.
	expect("unpaid purchase", b.Do(issue("c-77", "p-501")), "business_condition_not_met")
	// The payment provider's word is needed, and it must be the provider's.
	body := []byte(`{"type":"payment.confirmed","tenant":"workshop","purchase":"p-501","amount":2400000,"currency":"RSD","reference":"x"}`)
	if err := b.Ledger.Notify(context.Background(), broker.ProviderSignature([]byte("guess"), body, b.H.Now()), body); !errors.Is(err, broker.ErrProvider) {
		t.Fatalf("forged payment notification: %v", err)
	}
	if err := b.Ledger.Notify(context.Background(), broker.ProviderSignature(b.ProviderSecret, body, b.H.Now().Add(-time.Hour)), body); !errors.Is(err, broker.ErrProvider) {
		t.Fatalf("replayed old notification: %v", err)
	}
	// A real payment of the wrong amount confirms nothing.
	if err := b.Pay("payment.confirmed", "p-501", 100); !errors.Is(err, broker.ErrAmount) {
		t.Fatalf("underpayment: %v", err)
	}
	if err := b.Pay("payment.confirmed", "p-999", 100); !errors.Is(err, broker.ErrNoSuchPurchase) {
		t.Fatalf("unknown purchase: %v", err)
	}
	expect("still unpaid", b.Do(issue("c-77", "p-501")), "business_condition_not_met")
	if err := b.Pay("payment.confirmed", "p-501", 2400000); err != nil {
		t.Fatal(err)
	}
	// Somebody else's purchase, paid or not.
	b.Pay("payment.confirmed", "p-601", 2400000)
	expect("another customer's purchase", b.Do(issue("c-77", "p-601")), "object_not_accessible")
	// The signer on its own refuses what the ledger did not confirm, even
	// if a taken-over broker asks.
	if _, err := b.Signer.Issue(context.Background(), "made.up.confirmation", "use"); !errors.Is(err, broker.ErrPayment) {
		t.Fatalf("signer accepted a made-up confirmation: %v", err)
	}
	var conf string
	b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		var pay map[string]any
		tx.GetDoc(broker.KindPayment, "p-501", &pay)
		conf, _ = pay["confirmation"].(string)
		return nil
	})
	if _, err := b.Signer.Issue(context.Background(), conf, "resell"); !errors.Is(err, broker.ErrRightUnknown) {
		t.Fatalf("signer widened the package: %v", err)
	}
	// The legitimate issue, then the storm: fifty more requests.
	r := b.Do(issue("c-77", "p-501"))
	if r.Status != 200 {
		t.Fatalf("issue: %d %s", r.Status, r.Raw)
	}
	licence := r.Row()["license"].(string)
	for i := 0; i < 50; i++ {
		b.H.Advance(13 * time.Second)
		b.Sync()
		a := b.Authorize(issue("c-77", "p-501"))
		if a.Grant == "" {
			continue
		}
		if r := b.Execute(b.Licenses[i%3], issue("c-77", "p-501"), a); r.Status == 200 && r.Row()["license"] != licence {
			t.Fatal("a second licence was issued")
		}
	}
	// The same confirmation presented to the signer directly, many times.
	for i := 0; i < 10; i++ {
		out, err := b.Signer.Issue(context.Background(), conf, "use")
		if err != nil || out.License != licence {
			t.Fatalf("signer round %d: %v", i, err)
		}
	}
	if signed, recorded := b.licenses(t); signed != 2-1 || recorded != 1 {
		t.Fatalf("%d signed, %d recorded", signed, recorded)
	}
	// The key never left the signer: the answer carries a signature only.
	if strings.Contains(string(r.Raw), "seed") || strings.Contains(string(r.Raw), "private") {
		t.Fatal("key material in an answer")
	}
	// A refund opens the revocation procedure and stops further issuing.
	if err := b.Pay("payment.refunded", "p-501", 2400000); err != nil {
		t.Fatal(err)
	}
	var open map[string]any
	b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(broker.KindRevocation, "p-501", &open)
		return err
	})
	if open["state"] != "open" {
		t.Fatalf("no revocation case after the refund: %v", open)
	}
	b.Pay("payment.confirmed", "p-502", 900000)
	b.Pay("payment.refunded", "p-502", 900000)
	// A critical broker that has not heard from the control plane for a
	// minute stops, whatever the request.
	b.H.Advance(61 * time.Second)
	expect("no lease", b.Do(issue("c-77", "p-502")), "lease_expired")
	b.Sync()
	expect("refunded before issuing", b.Do(issue("c-77", "p-502")), "business_condition_not_met")
	if signed, _ := b.licenses(t); signed != 1 {
		t.Fatalf("%d licences signed", signed)
	}
}

// T14: an issuance that stays without a known outcome is finished by
// reconciliation, which asks the signer and never asks it to sign.
func TestT14ReconciliationFinishesWithoutSigning(t *testing.T) {
	fl := &flaky{failAfter: 1, lookupDown: 1}
	b := business(t, BusinessOptions{WrapSigner: func(s broker.LicenseSigner) broker.LicenseSigner { fl.inner = s; return fl }})
	b.Pay("payment.confirmed", "p-501", 2400000)
	b.Pay("payment.confirmed", "p-601", 2400000)
	if r := b.Do(issue("c-77", "p-501")); r.Code != "outcome_reconciling" {
		t.Fatalf("first attempt: %d %s", r.Status, r.Raw)
	}
	// p-601 was reserved, and the signer was never reached.
	fl.failBefore, fl.lookupDown = 1, 1
	if r := b.Do(issue("c-88", "p-601")); r.Code != "outcome_reconciling" {
		t.Fatalf("second purchase: %d %s", r.Status, r.Raw)
	}
	finished, pending, err := broker.Reconcile(context.Background(), b.Licenses[0], fl, Tenant)
	if err != nil || finished != 1 || pending != 1 {
		t.Fatalf("reconcile: finished %d, pending %d, %v", finished, pending, err)
	}
	if signed, recorded := b.licenses(t); signed != 1 || recorded != 1 {
		t.Fatalf("%d signed, %d recorded", signed, recorded)
	}
}

// T13, broker part: when the trail cannot take another entry, binding
// operations stop. Reads continue and their loss is counted.
func TestT13NoBindingEffectWithoutARecord(t *testing.T) {
	b := business(t, BusinessOptions{QueueCapacity: 6})
	q := b.Queues["orders-broker-1"]
	b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		for i := 0; i < 12; i++ {
			if err := broker.SeedOrder(tx, broker.Order{OrderID: fmt.Sprintf("o-t%02d", i), Owner: "c-77", Status: "paid", Total: 10000, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true}); err != nil {
				return err
			}
		}
		return nil
	})
	done, blocked := 0, 0
	for i := 0; i < 12; i++ {
		// The control plane is unreachable: nothing leaves the queue.
		o := refund("sava", fmt.Sprintf("o-t%02d", i), 10000, fmt.Sprintf("refund-%d", i))
		a := b.Authorize(o)
		r := b.Execute(b.Orders[0], o, a)
		switch {
		case r.Status == 200:
			done++
		case r.Code == "audit_unavailable":
			blocked++
		}
		// Reads in between fill the queue as well.
		b.Do(readOrder("c-77", "o-1001"))
		b.H.Advance(7 * time.Second)
	}
	n, _ := b.refunds(t)
	if blocked == 0 || n != done {
		t.Fatalf("%d refunds executed, %d recorded as done, %d blocked", n, done, blocked)
	}
	st := q.Stats()
	if st.Queued > 6 {
		t.Fatalf("queue holds %d entries with a capacity of 6", st.Queued)
	}
	// Everything that was executed has its entry in the queue.
	recorded := 0
	for _, e := range q.Pending(100) {
		if e.Type == "broker.operation" && e.Detail["operation"] == "order.refund" {
			recorded++
		}
	}
	if recorded < done {
		t.Fatalf("%d refunds executed but only %d entries queued", done, recorded)
	}
	// A read still answers while the queue is full; the lost entry is
	// counted and reported with the next one that fits.
	if r := b.Do(readOrder("c-77", "o-1001")); r.Status != 200 {
		t.Fatalf("read with a full queue: %d %s", r.Status, r.Raw)
	}
	if q.Stats().Dropped == 0 {
		t.Fatal("a routine entry was dropped without being counted")
	}
	// The link returns, the queue drains, binding operations work again.
	if err := b.Sync(); err != nil {
		t.Fatal(err)
	}
	if q.Stats().Queued != 0 {
		t.Fatalf("queue not drained: %+v", q.Stats())
	}
	b.H.Advance(time.Minute)
	if r := b.Do(refund("sava", "o-1003", 10000, "refund-after")); r.Status != 403 || r.Code != "business_condition_not_met" {
		// o-1003 has no confirmed recipient: refused for that reason, which
		// shows the request got past the trail check.
		t.Fatalf("after draining: %d %s", r.Status, r.Raw)
	}
	// The control plane received the entries and knows how many were lost.
	events := b.H.Do("ana", "GET", "/v1/audit?source=orders-broker-1&limit=200", nil)
	if list, _ := events.Body["events"].([]any); len(list) == 0 {
		t.Fatalf("no broker entries reached the central trail: %s", events.Raw)
	}
}
