// Package approval is the independent confirmation of one exact business
// effect (specification §6.1): a named person, on a surface the requesting
// application does not control, approves an operation with its object,
// parameters and amount. The approval is bound to all of them, so changing
// any of them afterwards voids it.
package approval

import (
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/strictjson"
)

// Typ is the JWS type of an approval.
const Typ = "stit-approval+jwt"

// MaxTTL bounds how long an approval may wait to be used.
const MaxTTL = 15 * time.Minute

// Claims is exactly what was approved.
type Claims struct {
	ID          string `json:"jti"`
	Issuer      string `json:"iss"`
	Audience    string `json:"aud"`
	Tenant      string `json:"tnt"`
	Environment string `json:"env"`
	Workload    string `json:"svc"`
	Operation   string `json:"op"`
	Resource    string `json:"res"`
	ParamsHash  string `json:"phash,omitempty"`
	Amount      int64  `json:"amt"`
	Intent      string `json:"intent"`
	// Requester is the subject the operation runs for; Approver is who
	// confirmed it. They are never the same person.
	Requester string `json:"sub"`
	Approver  string `json:"apr"`
	IssuedAt  int64  `json:"iat"`
	Expires   int64  `json:"exp"`
}

var (
	ErrInvalid  = errors.New("approval: not a valid approval")
	ErrExpired  = errors.New("approval: expired")
	ErrMismatch = errors.New("approval: does not cover this operation")
)

// Issue signs an approval.
func Issue(c Claims, kid string, key crypto.Signer) (string, error) {
	if c.ID == "" || c.Tenant == "" || c.Operation == "" || c.Resource == "" || c.Requester == "" || c.Approver == "" || c.Intent == "" || c.Audience == "" {
		return "", ErrInvalid
	}
	if c.Requester == c.Approver {
		return "", errors.New("approval: the requester cannot approve their own operation")
	}
	if c.Expires <= c.IssuedAt || time.Duration(c.Expires-c.IssuedAt)*time.Second > MaxTTL {
		return "", errors.New("approval: lifetime out of range")
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: Typ, Kid: kid}, payload, key)
}

// Verify checks signature and lifetime against pinned keys.
func Verify(compact string, keys map[string]ed25519.PublicKey, issuer string, now time.Time) (*Claims, error) {
	tok, err := jose.Parse(compact, Typ)
	if err != nil || tok.Header.JWK != nil {
		return nil, ErrInvalid
	}
	key, ok := keys[tok.Header.Kid]
	if !ok || tok.Verify(key) != nil {
		return nil, ErrInvalid
	}
	var c Claims
	if err := strictjson.Unmarshal(tok.Payload, &c); err != nil {
		return nil, ErrInvalid
	}
	if c.Issuer != issuer || c.Requester == c.Approver || c.Approver == "" || c.ID == "" {
		return nil, ErrInvalid
	}
	if c.Expires <= c.IssuedAt || time.Duration(c.Expires-c.IssuedAt)*time.Second > MaxTTL {
		return nil, ErrInvalid
	}
	if !now.Before(time.Unix(c.Expires, 0)) || now.Add(time.Minute).Before(time.Unix(c.IssuedAt, 0)) {
		return nil, ErrExpired
	}
	return &c, nil
}

// Covers reports whether the approval is for exactly this operation. Every
// field must be equal; there is no "at most" for an approved amount.
func (c *Claims) Covers(want Claims) error {
	if c.Audience != want.Audience || c.Tenant != want.Tenant || c.Environment != want.Environment || c.Workload != want.Workload ||
		c.Operation != want.Operation || c.Resource != want.Resource || c.ParamsHash != want.ParamsHash || c.Amount != want.Amount ||
		c.Intent != want.Intent || c.Requester != want.Requester {
		return ErrMismatch
	}
	return nil
}
