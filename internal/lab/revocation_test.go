package lab

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/store"
)

func revoke(user, purchase, decision, intent string) Op {
	return Op{Workload: "orders-api", User: user, Operation: "license.revoke", ResourceType: "purchase", ResourceID: purchase, Intent: intent,
		Params: map[string]any{"decision": decision, "note": "refund confirmed by phone"}}
}

func (b *Business) revocation(t *testing.T, purchase string) (r broker.Revocation) {
	t.Helper()
	err := b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(broker.KindRevocation, purchase, &r)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// sold issues a licence for a paid purchase and refunds it.
func (b *Business) sold(t *testing.T, user, purchase string, amount int64) string {
	t.Helper()
	if err := b.Pay("payment.confirmed", purchase, amount); err != nil {
		t.Fatal(err)
	}
	r := b.Do(issue(user, purchase))
	if r.Status != 200 {
		t.Fatalf("issue: %d %s", r.Status, r.Raw)
	}
	return r.Row()["license"].(string)
}

func TestARefundedLicenceIsRevokedByAPerson(t *testing.T) {
	b := business(t, BusinessOptions{})
	licence, other := b.sold(t, "c-77", "p-501", 2400000), b.sold(t, "c-88", "p-601", 2400000)

	// Without a refund there is nothing to decide, and the signer would not
	// do it for a broker that asks anyway.
	if r := b.Do(revoke("lena", "p-501", "revoke", "rv-0")); r.Status != 409 {
		t.Fatalf("revoked without a refund: %d %s", r.Status, r.Raw)
	}
	var pay map[string]any
	b.LicenseData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(broker.KindPayment, "p-501", &pay)
		return err
	})
	if _, err := b.Signer.Revoke(context.Background(), pay["confirmation"].(string), "use"); !errors.Is(err, broker.ErrRefund) {
		t.Fatalf("a payment confirmation revoked a licence: %v", err)
	}

	for p, amount := range map[string]int64{"p-501": 2400000, "p-601": 2400000} {
		if err := b.Pay("payment.refunded", p, amount); err != nil {
			t.Fatal(err)
		}
	}
	if r := b.revocation(t, "p-501"); r.State != "open" {
		t.Fatalf("after the refund: %+v", r)
	}
	if r := b.Do(revoke("sava", "p-501", "revoke", "rv-1")); r.Status == 200 {
		t.Fatal("support decided what is the lead's to decide")
	}
	if r := b.Do(revoke("lena", "p-501", "perhaps", "rv-1")); r.Status != 400 {
		t.Fatalf("an unknown decision: %d %s", r.Status, r.Raw)
	}
	if r := b.Do(revoke("lena", "p-501", "revoke", "rv-2")); r.Status != 200 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	if r := b.Do(revoke("lena", "p-601", "keep", "rv-3")); r.Status != 200 {
		t.Fatalf("keep: %d %s", r.Status, r.Raw)
	}
	if one, two := b.revocation(t, "p-501"), b.revocation(t, "p-601"); one.State != "revoked" || one.DecidedBy != "lena" || two.State != "kept" {
		t.Fatalf("recorded: %+v, %+v", one, two)
	}
	// A decision is made once; the same request gets the same answer.
	if r := b.Do(revoke("lena", "p-501", "revoke", "rv-2")); r.Status != 200 {
		t.Errorf("the same decision again: %d %s", r.Status, r.Raw)
	}
	if r := b.Do(revoke("lena", "p-501", "keep", "rv-4")); r.Status != 409 {
		t.Errorf("a decided case was decided again: %d %s", r.Status, r.Raw)
	}

	// The product learns it from the signed list, without a connection.
	list := ""
	msgs, err := b.LicenseData.Outbox(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		var body struct{ Revoked string }
		if m.Topic == "license.revoked" && json.Unmarshal(m.Payload, &body) == nil {
			list = body.Revoked
		}
	}
	now := b.H.Now()
	if _, err := broker.CheckLicense(licence, list, b.EntitleKeys, now.Add(-time.Hour)); !errors.Is(err, broker.ErrRevoked) {
		t.Errorf("the revoked licence: %v", err)
	}
	if _, err := broker.CheckLicense(other, list, b.EntitleKeys, now.Add(-time.Hour)); err != nil {
		t.Errorf("the licence that stays: %v", err)
	}
	if _, err := broker.CheckLicense(other, list, b.EntitleKeys, now.Add(time.Hour)); err == nil {
		t.Error("an old list was accepted")
	}
	// The signer does not sign it again, whoever asks.
	if _, err := b.Signer.Issue(context.Background(), pay["confirmation"].(string), "use"); !errors.Is(err, broker.ErrRevoked) {
		t.Errorf("a revoked entitlement was issued again: %v", err)
	}
}

// The money goes back while the licence is being issued: the refund finds no
// licence, and the issuance must not forget it.
func TestARefundDuringIssuanceOpensTheCase(t *testing.T) {
	b := business(t, BusinessOptions{})
	if err := b.Pay("payment.confirmed", "p-501", 2400000); err != nil {
		t.Fatal(err)
	}
	refunded := false
	for _, lb := range b.Licenses {
		lb.Fault = func(point string) error {
			if point == "after_sign" && !refunded {
				refunded = true
				return b.Pay("payment.refunded", "p-501", 2400000)
			}
			return nil
		}
	}
	r := b.Do(issue("c-77", "p-501"))
	if !refunded || r.Status != 200 {
		t.Fatalf("refunded in between: %v, answer %d %s", refunded, r.Status, r.Raw)
	}
	if got := b.revocation(t, "p-501"); got.State != "open" {
		t.Fatalf("nobody will hear of this licence: %+v", got)
	}
}

func TestAnInterruptedRevocationIsFinishedByTheSameDecision(t *testing.T) {
	fl := &flaky{}
	b := business(t, BusinessOptions{WrapSigner: func(s broker.LicenseSigner) broker.LicenseSigner { fl.inner = s; return fl }})
	b.sold(t, "c-77", "p-501", 2400000)
	if err := b.Pay("payment.refunded", "p-501", 2400000); err != nil {
		t.Fatal(err)
	}
	fl.failAfter = 1
	if r := b.Do(revoke("lena", "p-501", "revoke", "rv-1")); r.Code != "outcome_reconciling" {
		t.Fatalf("the signer's answer was lost: %d %s", r.Status, r.Raw)
	}
	if got := b.revocation(t, "p-501"); got.State != "open" {
		t.Fatalf("recorded without an answer: %+v", got)
	}
	if r := b.Do(revoke("lena", "p-501", "revoke", "rv-1")); r.Status != 200 {
		t.Fatalf("again: %d %s", r.Status, r.Raw)
	}
	if got := b.revocation(t, "p-501"); got.State != "revoked" {
		t.Fatalf("%+v", got)
	}
}
