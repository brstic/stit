// Package lease implements the short lived proof that an enforcement point is
// still in contact with the control plane.
//
// Critical services may only be served while a valid lease is held. If the
// control channel is cut - even while the data transport keeps working - the
// lease runs out and critical flows are suspended within its lifetime (60 s by
// default). Ordinary services keep running on the last signed bundle until
// that bundle itself expires.
package lease

import (
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/strictjson"
)

// Typ is the JWS typ header of a lease.
const Typ = "stit-lease+jwt"

// DefaultTTL is the longest a critical flow may outlive the control channel.
const DefaultTTL = 60 * time.Second

// MaxTTL is the longest lifetime a lease may have. It is enforced by the
// verifier, not by configuration: a lease that claims more is not a lease,
// so no setting and no mistake on the issuing side can stretch the time a
// critical service runs without the control plane beyond it.
const MaxTTL = 60 * time.Second

var (
	ErrInvalid = errors.New("lease: invalid")
	ErrExpired = errors.New("lease: expired")
	ErrSubject = errors.New("lease: issued to another instance")
)

// Claims is the lease content. Besides proving liveness it tells the holder
// which policy revision and revocation epoch are current, so an instance that
// is behind knows it before serving a critical request.
type Claims struct {
	Issuer          string `json:"iss"`
	Instance        string `json:"sub"`
	Tenant          string `json:"ten"`
	Environment     string `json:"env"`
	IssuedAt        int64  `json:"iat"`
	Expires         int64  `json:"exp"`
	Revision        int64  `json:"rev"`
	RevocationEpoch int64  `json:"epoch"`
}

// Issue signs a lease.
func Issue(c Claims, ttl time.Duration, now time.Time, keyID string, key crypto.Signer) (string, error) {
	if ttl <= 0 {
		return "", errors.New("lease: ttl must be positive")
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	c.IssuedAt = now.Unix()
	c.Expires = now.Add(ttl).Unix()
	if c.Expires <= c.IssuedAt {
		c.Expires = c.IssuedAt + 1
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: Typ, Kid: keyID}, payload, key)
}

// Verify checks a lease for the given instance at time now.
func Verify(compact string, keys map[string]ed25519.PublicKey, tenant, environment, instance string, now time.Time) (*Claims, error) {
	tok, err := jose.Parse(compact, Typ)
	if err != nil {
		return nil, ErrInvalid
	}
	key, ok := keys[tok.Header.Kid]
	if !ok || tok.Header.JWK != nil {
		return nil, ErrInvalid
	}
	if err := tok.Verify(key); err != nil {
		return nil, ErrInvalid
	}
	var c Claims
	if err := strictjson.Unmarshal(tok.Payload, &c); err != nil {
		return nil, ErrInvalid
	}
	if c.Instance != instance || c.Tenant != tenant || c.Environment != environment {
		return nil, ErrSubject
	}
	if now.Unix() >= c.Expires {
		return nil, ErrExpired
	}
	if c.IssuedAt > now.Add(5*time.Second).Unix() || c.Expires-c.IssuedAt > int64(MaxTTL/time.Second) {
		return nil, ErrInvalid
	}
	return &c, nil
}
