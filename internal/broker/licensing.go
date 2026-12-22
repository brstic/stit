package broker

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/strictjson"
)

// Document kinds of the licence broker.
const (
	KindPurchase   = "purchase"
	KindPayment    = "payment"
	KindIssuance   = "issuance"
	KindLicense    = "license"
	KindRevocation = "license-revocation"
	KindRefunded   = "refund-confirmation"
)

// Revocation is the case a refund opens. A refund does not delete a licence:
// somebody decides, once, whether it is revoked or stays (goodwill, a partial
// refund, a mistake of the provider).
type Revocation struct {
	Purchase    string `json:"purchase"`
	Entitlement string `json:"entitlement"`
	State       string `json:"state"` // open | revoked | kept
	Reason      string `json:"reason"`
	OpenedAt    int64  `json:"openedAt"`
	DecidedAt   int64  `json:"decidedAt,omitempty"`
	DecidedBy   string `json:"decidedBy,omitempty"`
	Note        string `json:"note,omitempty"`
	Intent      string `json:"intent,omitempty"`
}

// openRevocation opens the case of a refunded purchase that has a licence.
// Whichever of the two is recorded last calls it.
func openRevocation(tx store.Tx, tenant, purchase, entitlement string, now time.Time) error {
	var r Revocation
	if _, err := tx.GetDoc(KindRevocation, purchase, &r); err == nil {
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	r = Revocation{Purchase: purchase, Entitlement: entitlement, State: "open", Reason: "refund", OpenedAt: now.Unix()}
	if _, err := tx.PutDoc(KindRevocation, purchase, r, store.MustCreate); err != nil {
		return err
	}
	return tx.Enqueue("license.revocation_opened", map[string]any{"purchase": purchase, "entitlement": entitlement})
}

// Purchase is one purchase item: what was bought, by whom, for how much.
type Purchase struct {
	PurchaseID string `json:"purchase_id"`
	Tenant     string `json:"tenant"`
	Owner      string `json:"owner"`
	Product    string `json:"product"`
	Amount     int64  `json:"amount"`
	Currency   string `json:"currency"`
	Paid       bool   `json:"paid"`
	Refunded   bool   `json:"refunded"`
	Fulfilled  bool   `json:"fulfilled"`
}

// SeedPurchase stores an unpaid purchase item (setup and tests).
func SeedPurchase(tx store.Tx, p Purchase) error {
	p.Tenant = tx.Tenant()
	_, err := tx.PutDoc(KindPurchase, p.PurchaseID, p, store.MustCreate)
	return err
}

// Ledger is the payment record of the licensing domain. It accepts payment
// news only from the payment provider (verified by the provider's signature
// over the bytes received) and states what it learned in a form the licence
// signer can verify on its own.
type Ledger struct {
	Store store.Store
	Key   crypto.Signer
	Kid   string
	// ProviderSecret verifies notifications of the payment provider.
	ProviderSecret []byte
	Clock          func() time.Time
}

func (l *Ledger) now() time.Time {
	if l.Clock != nil {
		return l.Clock()
	}
	return time.Now()
}

// ProviderSignature is the signature the payment provider puts on a
// notification: "t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>".
func ProviderSignature(secret, body []byte, at time.Time) string {
	t := strconv.FormatInt(at.Unix(), 10)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(t + "."))
	m.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (l *Ledger) verifyProvider(header string, body []byte) bool {
	var ts, sig string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	at, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(l.ProviderSecret) == 0 {
		return false
	}
	if d := l.now().Unix() - at; d > 300 || d < -300 {
		return false
	}
	return hmac.Equal([]byte(ProviderSignature(l.ProviderSecret, body, time.Unix(at, 0))), []byte("t="+ts+",v1="+strings.ToLower(sig)))
}

// Notification is what the payment provider sends.
type Notification struct {
	Type      string `json:"type"` // payment.confirmed | payment.refunded
	Tenant    string `json:"tenant"`
	Purchase  string `json:"purchase"`
	Amount    int64  `json:"amount"`
	Currency  string `json:"currency"`
	Reference string `json:"reference"`
}

// Errors of the ledger.
var (
	ErrProvider       = errors.New("ledger: notification not signed by the payment provider")
	ErrNoSuchPurchase = errors.New("ledger: no such purchase")
	ErrAmount         = errors.New("ledger: paid amount does not match the purchase")
)

// Notify processes one provider notification. It is idempotent.
func (l *Ledger) Notify(ctx context.Context, signature string, body []byte) error {
	if !l.verifyProvider(signature, body) {
		return ErrProvider
	}
	var n Notification
	if err := strictjson.Unmarshal(body, &n); err != nil || n.Tenant == "" || n.Purchase == "" {
		return ErrProvider
	}
	return l.Store.Tx(ctx, n.Tenant, func(tx store.Tx) error {
		var p Purchase
		ver, err := tx.GetDoc(KindPurchase, n.Purchase, &p)
		if errors.Is(err, store.ErrNotFound) {
			return ErrNoSuchPurchase
		} else if err != nil {
			return err
		}
		switch n.Type {
		case "payment.confirmed":
			if p.Paid {
				return nil
			}
			// The price is the one in the purchase record, not the one in
			// the notification and not one the shop could have sent.
			if n.Amount != p.Amount || n.Currency != p.Currency {
				return ErrAmount
			}
			conf := PaymentConfirmation{Tenant: n.Tenant, Purchase: p.PurchaseID, Product: p.Product, Owner: p.Owner, Amount: p.Amount, Currency: p.Currency, Reference: n.Reference, PaidAt: l.now().Unix()}
			payload, _ := json.Marshal(conf)
			signed, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypPayment, Kid: l.Kid}, payload, l.Key)
			if err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindPayment, p.PurchaseID, map[string]any{"confirmation": signed, "reference": n.Reference}, store.MustCreate); err != nil {
				return err
			}
			p.Paid = true
			if _, err := tx.PutDoc(KindPurchase, p.PurchaseID, p, ver); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "payment-ledger", Actor: "payment-provider", Action: "payment.confirmed", Resource: "purchase/" + p.PurchaseID, Outcome: "ok",
				Detail: mustJSON(map[string]any{"amount": p.Amount, "reference": n.Reference})})
		case "payment.refunded":
			if p.Refunded {
				return nil
			}
			p.Refunded = true
			if _, err := tx.PutDoc(KindPurchase, p.PurchaseID, p, ver); err != nil {
				return err
			}
			payload, _ := json.Marshal(RefundConfirmation{Tenant: n.Tenant, Purchase: p.PurchaseID, Reference: n.Reference, RefundedAt: l.now().Unix()})
			signed, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypRefund, Kid: l.Kid}, payload, l.Key)
			if err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindRefunded, p.PurchaseID, map[string]any{"confirmation": signed, "reference": n.Reference}, store.MustCreate); err != nil {
				return err
			}
			// A licence that is being issued right now has no record yet;
			// recording it opens the case then.
			var lic map[string]any
			if _, err := tx.GetDoc(KindLicense, p.PurchaseID+":use", &lic); err == nil {
				if err := openRevocation(tx, n.Tenant, p.PurchaseID, EntitlementID(n.Tenant, p.PurchaseID, "use"), l.now()); err != nil {
					return err
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "payment-ledger", Actor: "payment-provider", Action: "payment.refunded", Resource: "purchase/" + p.PurchaseID, Outcome: "ok", Detail: mustJSON(map[string]any{"reference": n.Reference})})
		}
		return ErrProvider
	})
}

// Handler receives provider notifications. It is reachable by the payment
// provider's webhook path, not through the web application.
func (l *Ledger) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err != nil || r.Method != http.MethodPost {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch err := l.Notify(r.Context(), r.Header.Get("X-Payment-Signature"), body); {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrProvider):
			http.Error(w, "signature", http.StatusUnauthorized)
		case errors.Is(err, ErrNoSuchPurchase), errors.Is(err, ErrAmount):
			http.Error(w, "rejected", http.StatusUnprocessableEntity)
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	})
}

// issuance is the broker's own record of one licence being issued.
type issuance struct {
	ID       string `json:"id"`
	Purchase string `json:"purchase"`
	Right    string `json:"right"`
	State    string `json:"state"` // reserved | done
	Intent   string `json:"intent"`
	Subject  string `json:"subject"`
	At       int64  `json:"at"`
}

// RegisterLicensing adds the operations of the licence broker.
//
// Issuing a licence has four steps, and the process can stop between any two
// of them: reserve the right, ask the signer, record the outcome, answer.
// Whatever happens, one confirmed purchase item yields at most one licence:
//
//   - the reservation is unique per purchase item and right;
//   - the signer is asked by a stable id and returns the same licence every
//     time;
//   - if the signer cannot be reached the issuance stays reserved and is
//     reported as reconciling - nothing is repeated blindly;
//   - the record of the outcome is unique too, and written together with
//     the purchase state and the trail.
func RegisterLicensing(b *Broker, signer LicenseSigner) {
	const right = "use"
	b.Register("license.issue", Operation{ResourceType: "purchase", Load: loadDoc(KindPurchase), Run: func(c *Call) (any, *Failure) {
		ctx, tenant, purchase := c.Context, c.Claims.Tenant, c.Claims.Resource
		key := purchase + ":" + right
		entID := EntitlementID(tenant, purchase, right)

		// Step 1: reserve, or find the earlier attempt.
		var payment string
		var done *Issued
		err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			payment, done = "", nil
			var lic Issued
			if _, err := tx.GetDoc(KindLicense, key, &lic); err == nil {
				done = &lic
				return nil
			}
			var pay map[string]any
			if _, err := tx.GetDoc(KindPayment, purchase, &pay); err != nil {
				return err
			}
			payment, _ = pay["confirmation"].(string)
			var is issuance
			if _, err := tx.GetDoc(KindIssuance, key, &is); errors.Is(err, store.ErrNotFound) {
				_, err = tx.PutDoc(KindIssuance, key, issuance{ID: entID, Purchase: purchase, Right: right, State: "reserved", Intent: c.Claims.Intent, Subject: c.Claims.Subject, At: b.now().Unix()}, store.MustCreate)
				return err
			} else if err != nil {
				return err
			}
			return nil
		})
		if errors.Is(err, store.ErrNotFound) {
			// Paid according to the purchase, but no confirmation of the
			// ledger: the two records disagree, so nothing is issued.
			return nil, refuse(http.StatusConflict, CodeReconciling, "no payment confirmation")
		}
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
		}
		if done != nil {
			// The same purchase asked again: the same licence, no new one.
			return map[string]any{"license": done.License, "entitlement": done.Entitlement, "replayed": true}, nil
		}
		if f := b.fault("after_reserve"); f != nil {
			return nil, f
		}

		// Step 2: the signer. It decides from the ledger's confirmation and
		// its own record; this broker only carries the request.
		issued, err := signer.Issue(ctx, payment, right)
		if err != nil {
			if errors.Is(err, ErrPayment) || errors.Is(err, ErrRightUnknown) || errors.Is(err, ErrRevoked) {
				return nil, refuse(http.StatusForbidden, "signer_refused", err.Error())
			}
			// Unknown outcome: maybe signed, maybe not. Ask by the stable
			// id; if that fails too, leave it for reconciliation.
			prior, ok, lerr := signer.Lookup(ctx, tenant, purchase, right)
			if lerr != nil || !ok {
				return nil, refuse(http.StatusServiceUnavailable, CodeReconciling, fmt.Sprint(err))
			}
			issued = prior
		}
		if issued.Entitlement.ID != entID || issued.Entitlement.Purchase != purchase || issued.Entitlement.Tenant != tenant || issued.Entitlement.Owner != c.Claims.Subject {
			return nil, refuse(http.StatusConflict, CodeConflict, "the signer's record does not match this purchase")
		}
		if f := b.fault("after_sign"); f != nil {
			return nil, f
		}

		// Step 3: record the outcome with everything that depends on it.
		err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			var lic Issued
			if _, err := tx.GetDoc(KindLicense, key, &lic); err == nil {
				return nil // another replica recorded the same outcome
			}
			var p Purchase
			ver, err := tx.GetDoc(KindPurchase, purchase, &p)
			if err != nil {
				return err
			}
			p.Fulfilled = true
			if _, err := tx.PutDoc(KindPurchase, purchase, p, ver); err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindLicense, key, map[string]any{"id": issued.Entitlement.ID, "entitlement": issued.Entitlement, "license": issued.License}, store.MustCreate); err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindIssuance, key, issuance{ID: entID, Purchase: purchase, Right: right, State: "done", Intent: c.Claims.Intent, Subject: c.Claims.Subject, At: b.now().Unix()}, store.AnyVersion); err != nil {
				return err
			}
			if p.Refunded {
				if err := openRevocation(tx, tenant, purchase, entID, b.now()); err != nil {
					return err
				}
			}
			if err := tx.AppendAudit(&store.AuditEvent{Source: b.Audience, Actor: c.Claims.Subject, Action: "license.issue", Resource: "purchase/" + purchase, Outcome: "ok",
				Detail: mustJSON(map[string]any{"entitlement": issued.Entitlement.ID, "intent": c.Claims.Intent, "grant": c.Claims.ID})}); err != nil {
				return err
			}
			return tx.Enqueue("license.issued", map[string]any{"purchase": purchase, "entitlement": issued.Entitlement.ID})
		})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return nil, refuse(http.StatusServiceUnavailable, CodeReconciling, err.Error())
		}
		b.Invalidate(tenant, "purchase", purchase)
		if f := b.fault("after_record"); f != nil {
			return nil, f
		}
		return map[string]any{"license": issued.License, "entitlement": issued.Entitlement, "replayed": false}, nil
	}})

	// The decision about a licence whose purchase was refunded. The signer
	// comes first: if the process stops in between, the case is still open
	// and the same decision finishes it.
	b.Register("license.revoke", Operation{ResourceType: "purchase", Load: loadDoc(KindPurchase), Completed: func(tx store.Tx, c *Call) (any, bool, error) {
		var r Revocation
		if _, err := tx.GetDoc(KindRevocation, c.Claims.Resource, &r); errors.Is(err, store.ErrNotFound) {
			return nil, false, nil
		} else if err != nil {
			return nil, false, err
		}
		return r, r.State != "open" && r.Intent == c.Claims.Intent && r.DecidedBy == c.Claims.Subject, nil
	}, Run: func(c *Call) (any, *Failure) {
		ctx, tenant, purchase := c.Context, c.Claims.Tenant, c.Claims.Resource
		decision, _ := c.Params["decision"].(string)
		note, _ := c.Params["note"].(string)
		if len(c.Params) != 2 || decision != "revoke" && decision != "keep" || strings.TrimSpace(note) == "" || len(note) > 500 {
			return nil, refuse(http.StatusBadRequest, CodeMalformed, `params are {"decision": "revoke"|"keep", "note": "why"}`)
		}
		var proof map[string]any
		var r Revocation
		err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			if _, err := tx.GetDoc(KindRevocation, purchase, &r); err != nil {
				return err
			}
			_, err := tx.GetDoc(KindRefunded, purchase, &proof)
			return err
		})
		if errors.Is(err, store.ErrNotFound) {
			return nil, refuse(http.StatusConflict, CodeConflict, "no refund has opened a case for this purchase")
		}
		if err != nil {
			return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
		}
		if r.State != "open" {
			return nil, refuse(http.StatusConflict, CodeConflict, "the case is already decided")
		}
		list := ""
		if decision == "revoke" {
			refund, _ := proof["confirmation"].(string)
			if list, err = signer.Revoke(ctx, refund, right); errors.Is(err, ErrRefund) {
				return nil, refuse(http.StatusForbidden, "signer_refused", err.Error())
			} else if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeReconciling, err.Error())
			}
			if f := b.fault("after_revoke"); f != nil {
				return nil, f
			}
		}
		var fail *Failure
		err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			fail = nil
			ver, err := tx.GetDoc(KindRevocation, purchase, &r)
			if err != nil {
				return err
			}
			if r.State != "open" {
				fail = refuse(http.StatusConflict, CodeConflict, "the case is already decided")
				return nil
			}
			r.State, r.DecidedAt, r.DecidedBy, r.Note, r.Intent = "kept", b.now().Unix(), c.Claims.Subject, note, c.Claims.Intent
			if decision == "revoke" {
				r.State = "revoked"
				if err := tx.Enqueue("license.revoked", map[string]any{"purchase": purchase, "entitlement": r.Entitlement, "revoked": list}); err != nil {
					return err
				}
			}
			if _, err := tx.PutDoc(KindRevocation, purchase, r, ver); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: b.Audience, Actor: c.Claims.Subject, Action: "license.revoke", Resource: "purchase/" + purchase, Outcome: "ok", Reason: r.State,
				Detail: mustJSON(map[string]any{"entitlement": r.Entitlement, "note": note, "intent": c.Claims.Intent, "grant": c.Claims.ID})})
		})
		if errors.Is(err, store.ErrConflict) {
			return nil, refuse(http.StatusConflict, CodeConflict, "somebody else decided at the same time")
		}
		if err != nil {
			return nil, refuse(http.StatusServiceUnavailable, CodeReconciling, err.Error())
		}
		if fail != nil {
			return nil, fail
		}
		return r, nil
	}})
}

// Reconcile finishes issuances that were reserved but never recorded: it
// asks the signer for the outcome by its stable id and records what it
// finds. It never asks the signer to sign.
func Reconcile(ctx context.Context, b *Broker, signer LicenseSigner, tenant string) (finished, pending int, err error) {
	var open []issuance
	err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		open = nil
		docs, err := tx.ListDocs(KindIssuance, "", 1000)
		if err != nil {
			return err
		}
		for _, d := range docs {
			var is issuance
			if json.Unmarshal(d.Body, &is) == nil && is.State == "reserved" {
				open = append(open, is)
			}
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	for _, is := range open {
		issued, ok, lerr := signer.Lookup(ctx, tenant, is.Purchase, is.Right)
		if lerr != nil || !ok {
			pending++
			continue
		}
		key := is.Purchase + ":" + is.Right
		err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			var p Purchase
			ver, err := tx.GetDoc(KindPurchase, is.Purchase, &p)
			if err != nil {
				return err
			}
			p.Fulfilled = true
			if _, err := tx.PutDoc(KindPurchase, is.Purchase, p, ver); err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindLicense, key, map[string]any{"id": issued.Entitlement.ID, "entitlement": issued.Entitlement, "license": issued.License}, store.MustCreate); err != nil {
				return err
			}
			if p.Refunded {
				if err := openRevocation(tx, tenant, is.Purchase, issued.Entitlement.ID, b.now()); err != nil {
					return err
				}
			}
			is.State = "done"
			if _, err := tx.PutDoc(KindIssuance, key, is, store.AnyVersion); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: b.Audience, Actor: "reconciler", Action: "license.reconciled", Resource: "purchase/" + is.Purchase, Outcome: "ok", Detail: mustJSON(map[string]any{"entitlement": issued.Entitlement.ID})})
		})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			pending++
			continue
		}
		finished++
	}
	return finished, pending, nil
}

// SignerClient reaches a signer running as its own process.
type SignerClient struct {
	URL  string
	HTTP *http.Client
}

func (c *SignerClient) do(ctx context.Context, method, path string, body any) (*Issued, int, error) {
	var out Issued
	status, err := c.call(ctx, method, path, body, &out)
	if err != nil {
		return nil, status, err
	}
	return &out, status, nil
}

func (c *SignerClient) call(ctx context.Context, method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, ErrSignerDown
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, ErrSignerDown
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		switch e.Error {
		case "payment_not_accepted":
			return resp.StatusCode, ErrPayment
		case "right_unknown":
			return resp.StatusCode, ErrRightUnknown
		case "refund_not_accepted":
			return resp.StatusCode, ErrRefund
		case "entitlement_revoked":
			return resp.StatusCode, ErrRevoked
		}
		return resp.StatusCode, ErrSignerDown
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, ErrSignerDown
	}
	return resp.StatusCode, nil
}

// Revoke implements LicenseSigner.
func (c *SignerClient) Revoke(ctx context.Context, refund, right string) (string, error) {
	var out struct {
		Revoked string `json:"revoked"`
	}
	_, err := c.call(ctx, http.MethodPost, "/v1/revocations", map[string]string{"refund": refund, "right": right}, &out)
	if err == nil && out.Revoked == "" {
		err = ErrSignerDown
	}
	return out.Revoked, err
}

// Issue implements LicenseSigner.
func (c *SignerClient) Issue(ctx context.Context, payment, right string) (*Issued, error) {
	out, _, err := c.do(ctx, http.MethodPost, "/v1/entitlements", map[string]string{"payment": payment, "right": right})
	return out, err
}

// Lookup implements LicenseSigner.
func (c *SignerClient) Lookup(ctx context.Context, tenant, purchase, right string) (*Issued, bool, error) {
	out, status, err := c.do(ctx, http.MethodGet, "/v1/entitlements/"+tenant+"/"+purchase+"/"+right, nil)
	if status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}
