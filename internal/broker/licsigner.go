package broker

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/strictjson"
)

// JWS types of the licensing chain.
const (
	TypPayment     = "stit-payment+jwt"
	TypEntitlement = "stit-entitlement+jwt"
	TypRefund      = "stit-refund+jwt"
	TypRevoked     = "stit-revoked-entitlements+jwt"
)

// PaymentConfirmation is the payment ledger's statement that one purchase
// item was paid. The ledger learns about payments from the payment provider,
// not from the web application.
type PaymentConfirmation struct {
	Tenant    string `json:"tnt"`
	Purchase  string `json:"purchase"`
	Product   string `json:"product"`
	Owner     string `json:"owner"`
	Amount    int64  `json:"amount"`
	Currency  string `json:"currency"`
	Reference string `json:"ref"`
	PaidAt    int64  `json:"paidAt"`
}

// Entitlement is the content of a licence: one right for one purchase item.
type Entitlement struct {
	// ID is stable: it is derived from organisation, purchase item and
	// right, so every attempt for the same purchase names the same
	// operation.
	ID       string `json:"jti"`
	Tenant   string `json:"tnt"`
	Purchase string `json:"purchase"`
	Product  string `json:"product"`
	Owner    string `json:"owner"`
	Right    string `json:"right"`
	IssuedAt int64  `json:"iat"`
}

// RefundConfirmation is the payment ledger's statement that the money of one
// purchase item went back.
type RefundConfirmation struct {
	Tenant     string `json:"tnt"`
	Purchase   string `json:"purchase"`
	Reference  string `json:"ref"`
	RefundedAt int64  `json:"refundedAt"`
}

// RevokedList names every revoked entitlement of an organisation. Whoever
// checks licences without a connection carries the newest list they have.
type RevokedList struct {
	Tenant   string   `json:"tnt"`
	IssuedAt int64    `json:"iat"`
	Revoked  []string `json:"revoked"` // entitlement ids, sorted
}

// Issued is a signed entitlement.
type Issued struct {
	Entitlement Entitlement `json:"entitlement"`
	License     string      `json:"license"`
}

// EntitlementID is the stable operation id of a right.
func EntitlementID(tenant, purchase, right string) string {
	sum := sha256.Sum256([]byte("stit-entitlement-v1\n" + tenant + "\n" + purchase + "\n" + right))
	return "ent-" + hex.EncodeToString(sum[:12])
}

// LicenseSigner is the isolated signer as the broker sees it.
type LicenseSigner interface {
	// Issue signs the entitlement for a confirmed payment, or returns the
	// one it signed before for the same purchase item and right.
	Issue(ctx context.Context, payment, right string) (*Issued, error)
	// Lookup returns the outcome of an earlier Issue by its stable id.
	Lookup(ctx context.Context, tenant, purchase, right string) (*Issued, bool, error)
	// Revoke ends the entitlement of a refunded purchase for good and
	// returns the signed list of all revoked ones. Repeating it changes
	// nothing.
	Revoke(ctx context.Context, refund, right string) (list string, err error)
}

// Errors of the signer.
var (
	ErrPayment      = errors.New("licsigner: payment confirmation not accepted")
	ErrRefund       = errors.New("licsigner: refund confirmation not accepted")
	ErrRevoked      = errors.New("licsigner: this entitlement is revoked")
	ErrRightUnknown = errors.New("licsigner: this right is not sold with this product")
	ErrSignerDown   = errors.New("licsigner: unavailable")
)

// Signer holds the licence signing key. It is deliberately small and takes
// no instruction from the application or the broker about what to sign: it
// builds the entitlement itself from a payment confirmation signed by the
// payment ledger, and it keeps its own record with a unique entry per
// organisation, purchase item and right. A broker that has been taken over
// can ask as often as it likes; it gets the same licence back.
type Signer struct {
	Key crypto.Signer
	Kid string
	// Ledger are the pinned keys of the payment ledger.
	Ledger map[string]ed25519.PublicKey
	// Catalog maps a product to the rights its purchase includes.
	Catalog map[string][]string
	// Journal is the signer's own store.
	Journal store.Store
	Clock   func() time.Time
}

const (
	kindEntitlement = "entitlement"
	kindRevoked     = "entitlement-revoked"
)

func (s *Signer) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

// VerifyPayment checks a payment confirmation against the pinned ledger keys.
func VerifyPayment(compact string, ledger map[string]ed25519.PublicKey) (*PaymentConfirmation, error) {
	tok, err := jose.Parse(compact, TypPayment)
	if err != nil || tok.Header.JWK != nil {
		return nil, ErrPayment
	}
	key, ok := ledger[tok.Header.Kid]
	if !ok || tok.Verify(key) != nil {
		return nil, ErrPayment
	}
	var p PaymentConfirmation
	if err := strictjson.Unmarshal(tok.Payload, &p); err != nil || p.Tenant == "" || p.Purchase == "" || p.Product == "" || p.Owner == "" || p.Amount <= 0 {
		return nil, ErrPayment
	}
	return &p, nil
}

// Issue implements LicenseSigner.
func (s *Signer) Issue(ctx context.Context, payment, right string) (*Issued, error) {
	p, err := VerifyPayment(payment, s.Ledger)
	if err != nil {
		return nil, err
	}
	if !contains(s.Catalog[p.Product], right) {
		return nil, ErrRightUnknown
	}
	id := EntitlementID(p.Tenant, p.Purchase, right)
	var out *Issued
	err = s.Journal.Tx(ctx, p.Tenant, func(tx store.Tx) error {
		var gone map[string]any
		if _, err := tx.GetDoc(kindRevoked, id, &gone); err == nil {
			return ErrRevoked
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		var prior Issued
		if _, err := tx.GetDoc(kindEntitlement, id, &prior); err == nil {
			out = &prior
			return nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		ent := Entitlement{ID: id, Tenant: p.Tenant, Purchase: p.Purchase, Product: p.Product, Owner: p.Owner, Right: right, IssuedAt: s.now().Unix()}
		payload, _ := json.Marshal(ent)
		lic, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypEntitlement, Kid: s.Kid}, payload, s.Key)
		if err != nil {
			return err
		}
		out = &Issued{Entitlement: ent, License: lic}
		// The unique entry and the signature are one step: if the entry
		// cannot be written, the signature is never returned.
		_, err = tx.PutDoc(kindEntitlement, id, out, store.MustCreate)
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		// Another request for the same right won; return its result.
		if prior, ok, lerr := s.Lookup(ctx, p.Tenant, p.Purchase, right); lerr == nil && ok {
			return prior, nil
		}
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Revoke implements LicenseSigner. Like Issue it takes nobody's word but the
// ledger's: a broker that has been taken over cannot revoke the licence of a
// purchase that was not refunded.
func (s *Signer) Revoke(ctx context.Context, refund, right string) (string, error) {
	tok, err := jose.Parse(refund, TypRefund)
	if err != nil || tok.Header.JWK != nil {
		return "", ErrRefund
	}
	key, ok := s.Ledger[tok.Header.Kid]
	if !ok || tok.Verify(key) != nil {
		return "", ErrRefund
	}
	var r RefundConfirmation
	if err := strictjson.Unmarshal(tok.Payload, &r); err != nil || r.Tenant == "" || r.Purchase == "" {
		return "", ErrRefund
	}
	id := EntitlementID(r.Tenant, r.Purchase, right)
	err = s.Journal.Tx(ctx, r.Tenant, func(tx store.Tx) error {
		_, err := tx.PutDoc(kindRevoked, id, map[string]any{"purchase": r.Purchase, "right": right, "ref": r.Reference, "at": s.now().Unix()}, store.MustCreate)
		return err
	})
	if err != nil && !errors.Is(err, store.ErrConflict) {
		return "", err
	}
	return s.Revoked(ctx, r.Tenant)
}

// Revoked signs the list of the organisation's revoked entitlements.
func (s *Signer) Revoked(ctx context.Context, tenant string) (string, error) {
	list := RevokedList{Tenant: tenant, Revoked: []string{}}
	err := s.Journal.Tx(ctx, tenant, func(tx store.Tx) error {
		list.Revoked = list.Revoked[:0]
		// The time is taken before reading: a list never claims to be
		// newer than what it contains.
		list.IssuedAt = s.now().Unix()
		after := ""
		for {
			docs, err := tx.ListDocs(kindRevoked, after, 500)
			if err != nil {
				return err
			}
			for _, d := range docs {
				list.Revoked = append(list.Revoked, d.ID)
			}
			if len(docs) < 500 {
				return nil
			}
			after = docs[len(docs)-1].ID
		}
	})
	if err != nil {
		return "", err
	}
	sort.Strings(list.Revoked)
	payload, _ := json.Marshal(list)
	return jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypRevoked, Kid: s.Kid}, payload, s.Key)
}

// Lookup implements LicenseSigner.
func (s *Signer) Lookup(ctx context.Context, tenant, purchase, right string) (*Issued, bool, error) {
	var out Issued
	found := false
	err := s.Journal.Tx(ctx, tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(kindEntitlement, EntitlementID(tenant, purchase, right), &out)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		found = err == nil
		return err
	})
	return &out, found, err
}

// Count returns how many entitlements exist for a tenant.
func (s *Signer) Count(ctx context.Context, tenant string) (int, error) {
	n := 0
	err := s.Journal.Tx(ctx, tenant, func(tx store.Tx) error {
		n = 0
		after := ""
		for {
			docs, err := tx.ListDocs(kindEntitlement, after, 500)
			if err != nil {
				return err
			}
			n += len(docs)
			if len(docs) < 500 {
				return nil
			}
			after = docs[len(docs)-1].ID
		}
	})
	return n, err
}

// VerifyLicense checks a licence against the signer's public keys.
func VerifyLicense(compact string, keys map[string]ed25519.PublicKey) (*Entitlement, error) {
	tok, err := jose.Parse(compact, TypEntitlement)
	if err != nil {
		return nil, err
	}
	key, ok := keys[tok.Header.Kid]
	if !ok {
		return nil, jose.ErrKey
	}
	if err := tok.Verify(key); err != nil {
		return nil, err
	}
	var e Entitlement
	if err := strictjson.Unmarshal(tok.Payload, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// CheckLicense verifies a licence and that the list does not revoke it. An
// older list than notBefore is refused: how old a list may be is for the
// product to say.
func CheckLicense(license, list string, keys map[string]ed25519.PublicKey, notBefore time.Time) (*Entitlement, error) {
	e, err := VerifyLicense(license, keys)
	if err != nil {
		return nil, err
	}
	tok, err := jose.Parse(list, TypRevoked)
	if err != nil {
		return nil, err
	}
	key, ok := keys[tok.Header.Kid]
	if !ok {
		return nil, jose.ErrKey
	}
	if err := tok.Verify(key); err != nil {
		return nil, err
	}
	var l RevokedList
	if err := strictjson.Unmarshal(tok.Payload, &l); err != nil {
		return nil, err
	}
	if l.Tenant != e.Tenant || l.IssuedAt < notBefore.Unix() {
		return nil, errors.New("licsigner: the list is of another organisation or too old")
	}
	if contains(l.Revoked, e.ID) {
		return nil, ErrRevoked
	}
	return e, nil
}

// Handler exposes the signer to the licence broker only.
func (s *Signer) Handler(allow func(*http.Request) bool) http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !allow(r) {
				write(w, http.StatusForbidden, map[string]string{"error": "caller_not_allowed"})
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("POST /v1/entitlements", guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Payment string `json:"payment"`
			Right   string `json:"right"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			write(w, http.StatusBadRequest, map[string]string{"error": "request_malformed"})
			return
		}
		out, err := s.Issue(r.Context(), req.Payment, req.Right)
		switch {
		case errors.Is(err, ErrPayment):
			write(w, http.StatusForbidden, map[string]string{"error": "payment_not_accepted"})
		case errors.Is(err, ErrRightUnknown):
			write(w, http.StatusForbidden, map[string]string{"error": "right_unknown"})
		case errors.Is(err, ErrRevoked):
			write(w, http.StatusForbidden, map[string]string{"error": "entitlement_revoked"})
		case err != nil:
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		default:
			write(w, http.StatusOK, out)
		}
	}))
	list := func(w http.ResponseWriter, out string, err error) {
		switch {
		case errors.Is(err, ErrRefund):
			write(w, http.StatusForbidden, map[string]string{"error": "refund_not_accepted"})
		case err != nil:
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		default:
			write(w, http.StatusOK, map[string]string{"revoked": out})
		}
	}
	mux.HandleFunc("POST /v1/revocations", guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Refund string `json:"refund"`
			Right  string `json:"right"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			write(w, http.StatusBadRequest, map[string]string{"error": "request_malformed"})
			return
		}
		out, err := s.Revoke(r.Context(), req.Refund, req.Right)
		list(w, out, err)
	}))
	mux.HandleFunc("GET /v1/revocations/{tenant}", guard(func(w http.ResponseWriter, r *http.Request) {
		out, err := s.Revoked(r.Context(), r.PathValue("tenant"))
		list(w, out, err)
	}))
	mux.HandleFunc("GET /v1/entitlements/{tenant}/{purchase}/{right}", guard(func(w http.ResponseWriter, r *http.Request) {
		out, ok, err := s.Lookup(r.Context(), r.PathValue("tenant"), r.PathValue("purchase"), r.PathValue("right"))
		switch {
		case err != nil:
			write(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
		case !ok:
			write(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		default:
			write(w, http.StatusOK, out)
		}
	}))
	return mux
}
