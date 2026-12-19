// Package grant implements the short lived, signed permission that STIT hands
// to a client for exactly one service and operation.
//
// A grant alone is useless: it is bound (cnf.jkt) to a key held by the client
// and every use must be accompanied by a fresh proof of possession signed with
// that key. Every enforcement point (relay, connector, broker) verifies the
// grant independently against its own trust store; none of them trusts that an
// upstream component already did.
package grant

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/strictjson"
)

const (
	// TypGrant and TypProof are the typ headers; they keep the two token kinds
	// from being confused with each other or with tokens of another system.
	TypGrant = "stit-grant+jwt"
	TypProof = "stit-pop+jwt"

	// DefaultSkew is the tolerated clock difference between issuer and verifier.
	DefaultSkew = 5 * time.Second
	// DefaultProofMaxAge bounds how old a proof of possession may be.
	DefaultProofMaxAge = 30 * time.Second
	// MaxTTL is the longest lifetime any grant may have, regardless of policy.
	MaxTTL = 12 * time.Hour
)

// Reason is a stable machine readable denial code. Codes never change meaning;
// they are what operators search for during an investigation.
type Reason string

const (
	ReasonMalformed     Reason = "grant_malformed"
	ReasonUnknownIssuer Reason = "grant_unknown_issuer"
	ReasonSignature     Reason = "grant_bad_signature"
	ReasonExpired       Reason = "grant_expired"
	ReasonNotYetValid   Reason = "grant_not_yet_valid"
	ReasonLifetime      Reason = "grant_lifetime_exceeded"
	ReasonAudience      Reason = "grant_wrong_audience"
	ReasonMismatch      Reason = "grant_scope_mismatch"
	ReasonRevoked       Reason = "grant_revoked"
	ReasonProofMissing  Reason = "proof_missing"
	ReasonProofInvalid  Reason = "proof_invalid"
	ReasonProofStale    Reason = "proof_stale"
	ReasonProofKey      Reason = "proof_key_mismatch"
	ReasonReplay        Reason = "grant_replayed"
	ReasonExhausted     Reason = "grant_uses_exhausted"
	ReasonUnavailable   Reason = "replay_store_unavailable"
)

// Error carries the denial reason. Callers map it to an audit event; the peer
// only ever learns the code.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return string(e.Reason)
	}
	return string(e.Reason) + ": " + e.Detail
}

func deny(r Reason, format string, a ...any) error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, a...)}
}

// ReasonOf extracts the reason code from an error returned by Verify.
func ReasonOf(err error) Reason {
	var ge *Error
	if errors.As(err, &ge) {
		return ge.Reason
	}
	return ""
}

// Confirm binds the grant to a client key (RFC 7800 style).
type Confirm struct {
	JKT string `json:"jkt"`
}

// Limits restrict what an operation may return. They travel inside the grant
// so the broker enforces exactly what was authorised, not what it believes
// the current policy to be.
type Limits struct {
	MaxRows  int      `json:"maxRows,omitempty"`
	Fields   []string `json:"fields,omitempty"`
	MaxBytes int64    `json:"maxBytes,omitempty"`
}

// Claims is the full content of a grant.
type Claims struct {
	Issuer         string  `json:"iss"`
	Audience       string  `json:"aud"`
	Tenant         string  `json:"ten"`
	Environment    string  `json:"env"`
	Subject        string  `json:"sub"`
	Service        string  `json:"svc"`
	Operation      string  `json:"op"`
	Resource       string  `json:"res,omitempty"`
	ParamsHash     string  `json:"phash,omitempty"`
	Intent         string  `json:"intent,omitempty"`
	IssuedAt       int64   `json:"iat"`
	Expires        int64   `json:"exp"`
	ID             string  `json:"jti"`
	PolicyRevision int64   `json:"rev"`
	Confirm        Confirm `json:"cnf"`
	MaxUses        int     `json:"uses"`
	Session        string  `json:"sid,omitempty"`
	Parent         string  `json:"par,omitempty"`
	Critical       bool    `json:"critical,omitempty"`
	Limits         *Limits `json:"lim,omitempty"`
	// Policy names the rule the issuer matched. The enforcement point looks
	// it up in its own policy; it is a pointer, not an authority.
	Policy string `json:"pol,omitempty"`
	// Amount is the business amount the decision was made for.
	Amount int64 `json:"amt,omitempty"`
	// Groups and Roles carry the verified attributes the decision used, so an
	// enforcement point can evaluate prohibitions that name them.
	Groups []string `json:"grp,omitempty"`
	Roles  []string `json:"rol,omitempty"`
	// Budget is the remaining spend ceiling of a delegated task.
	Budget int64 `json:"bud,omitempty"`
	// Tools lists what a delegated task may call.
	Tools []string `json:"tools,omitempty"`
}

// ProofClaims is the proof of possession payload.
type ProofClaims struct {
	// GrantHash is base64url(SHA-256(grant)); it ties the proof to one grant.
	GrantHash string `json:"ath"`
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	ID        string `json:"jti"`
}

// Issuer signs grants. The private key should live in the authorization
// service only.
type Issuer struct {
	ID    string
	KeyID string
	Key   crypto.Signer
	Clock func() time.Time
}

// NewID returns 128 bits of randomness as hex, used for jti and intent ids.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("grant: entropy unavailable: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// Issue fills in issuer, times and id, then signs. ttl is clamped to MaxTTL.
func (i *Issuer) Issue(c Claims, ttl time.Duration) (string, *Claims, error) {
	if c.Audience == "" || c.Tenant == "" || c.Subject == "" || c.Service == "" || c.Operation == "" {
		return "", nil, errors.New("grant: audience, tenant, subject, service and operation are required")
	}
	if c.Confirm.JKT == "" {
		return "", nil, errors.New("grant: a grant must be bound to a client key")
	}
	if ttl <= 0 || ttl > MaxTTL {
		return "", nil, errors.New("grant: ttl out of range")
	}
	now := time.Now()
	if i.Clock != nil {
		now = i.Clock()
	}
	c.Issuer = i.ID
	c.IssuedAt = now.Unix()
	c.Expires = now.Add(ttl).Unix()
	if c.Expires <= c.IssuedAt {
		c.Expires = c.IssuedAt + 1
	}
	if c.ID == "" {
		c.ID = NewID()
	}
	if c.MaxUses <= 0 {
		c.MaxUses = 1
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", nil, err
	}
	tok, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypGrant, Kid: i.KeyID}, payload, i.Key)
	if err != nil {
		return "", nil, err
	}
	return tok, &c, nil
}

// Prove creates the proof of possession a client attaches to one use of a
// grant.
func Prove(grantCompact, audience string, clientKey ed25519.PrivateKey, now time.Time) (string, error) {
	return ProveWithID(grantCompact, audience, clientKey, now, NewID())
}

// ProveWithID is Prove with a caller chosen proof id; it exists so that test
// vectors are reproducible.
func ProveWithID(grantCompact, audience string, clientKey ed25519.PrivateKey, now time.Time, id string) (string, error) {
	pub, ok := clientKey.Public().(ed25519.PublicKey)
	if !ok {
		return "", jose.ErrKey
	}
	jwk := jose.NewJWK(pub)
	payload, err := json.Marshal(ProofClaims{
		GrantHash: jose.Hash(grantCompact),
		Audience:  audience,
		IssuedAt:  now.Unix(),
		ID:        id,
	})
	if err != nil {
		return "", err
	}
	return jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: TypProof, JWK: &jwk}, payload, clientKey)
}

// TrustedKey is an issuer key pinned in the verifier's own configuration.
type TrustedKey struct {
	Issuer string
	Key    ed25519.PublicKey
}

// ReplayStore atomically consumes uses. Implementations must be safe across
// every instance that can accept the same grant; for binding operations that
// means a consistent store, not a per-process cache.
type ReplayStore interface {
	// Consume records one use of key. It returns the use number (1-based)
	// and ok=false when maxUses has already been reached. Entries may be
	// forgotten after expires.
	Consume(ctx context.Context, key string, maxUses int, expires time.Time) (use int, ok bool, err error)
}

// Expect lists the properties the enforcement point requires. Empty fields
// are not checked, which lets a connector check service+operation while a
// broker additionally pins resource and parameters.
type Expect struct {
	Tenant      string
	Environment string
	Service     string
	Operation   string
	Resource    string
	ParamsHash  string
}

// Verifier validates grants for one audience.
type Verifier struct {
	Audience    string
	Trusted     map[string]TrustedKey // by kid
	Replay      ReplayStore
	Revocations *revocation.List
	Clock       func() time.Time
	Skew        time.Duration
	ProofMaxAge time.Duration
}

func (v *Verifier) now() time.Time {
	if v.Clock != nil {
		return v.Clock()
	}
	return time.Now()
}

// Inspect validates signature, audience, lifetime, scope and revocation but
// does not consume a use and does not require a proof. It is for components
// that need to look at a grant they will not act on (for example a relay
// routing to a connector that performs the binding check itself).
func (v *Verifier) Inspect(grantCompact string, exp Expect) (*Claims, error) {
	tok, err := jose.Parse(grantCompact, TypGrant)
	if err != nil {
		return nil, deny(ReasonMalformed, "%v", err)
	}
	if tok.Header.JWK != nil {
		return nil, deny(ReasonMalformed, "grant must not carry its own key")
	}
	tk, ok := v.Trusted[tok.Header.Kid]
	if !ok || tok.Header.Kid == "" {
		return nil, deny(ReasonUnknownIssuer, "kid %q", tok.Header.Kid)
	}
	if err := tok.Verify(tk.Key); err != nil {
		return nil, deny(ReasonSignature, "")
	}
	var c Claims
	if err := strictjson.UnmarshalLoose(tok.Payload, &c); err != nil {
		return nil, deny(ReasonMalformed, "claims: %v", err)
	}
	if c.Issuer != tk.Issuer {
		return nil, deny(ReasonUnknownIssuer, "issuer %q does not own kid %q", c.Issuer, tok.Header.Kid)
	}
	skew := v.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	now := v.now()
	if c.Expires <= c.IssuedAt || time.Duration(c.Expires-c.IssuedAt)*time.Second > MaxTTL {
		return nil, deny(ReasonLifetime, "")
	}
	if now.After(time.Unix(c.Expires, 0)) || now.Equal(time.Unix(c.Expires, 0)) {
		return nil, deny(ReasonExpired, "")
	}
	if now.Add(skew).Before(time.Unix(c.IssuedAt, 0)) {
		return nil, deny(ReasonNotYetValid, "")
	}
	if c.Audience == "" || c.Audience != v.Audience {
		return nil, deny(ReasonAudience, "")
	}
	if c.ID == "" || c.Tenant == "" || c.Subject == "" || c.Service == "" || c.Operation == "" || c.Confirm.JKT == "" || c.MaxUses < 1 {
		return nil, deny(ReasonMalformed, "required claim missing")
	}
	if (exp.Tenant != "" && exp.Tenant != c.Tenant) ||
		(exp.Environment != "" && exp.Environment != c.Environment) ||
		(exp.Service != "" && exp.Service != c.Service) ||
		(exp.Operation != "" && exp.Operation != c.Operation) ||
		(exp.Resource != "" && exp.Resource != c.Resource) ||
		(exp.ParamsHash != "" && exp.ParamsHash != c.ParamsHash) {
		return nil, deny(ReasonMismatch, "")
	}
	if v.Revocations != nil && v.Revocations.Revoked(revocation.Subject{
		GrantID: c.ID, Session: c.Session, Parent: c.Parent, KeyID: tok.Header.Kid,
		Tenant: c.Tenant, Subject: c.Subject, IssuedAt: c.IssuedAt,
	}) {
		return nil, deny(ReasonRevoked, "")
	}
	return &c, nil
}

// CheckProof validates a proof of possession against already inspected
// claims, without consuming anything.
func (v *Verifier) CheckProof(grantCompact, proofCompact string, c *Claims) (*ProofClaims, error) {
	if proofCompact == "" {
		return nil, deny(ReasonProofMissing, "")
	}
	tok, err := jose.Parse(proofCompact, TypProof)
	if err != nil {
		return nil, deny(ReasonProofInvalid, "%v", err)
	}
	if tok.Header.JWK == nil || tok.Header.Kid != "" {
		return nil, deny(ReasonProofInvalid, "proof must carry exactly its public key")
	}
	pub, err := tok.Header.JWK.Key()
	if err != nil {
		return nil, deny(ReasonProofInvalid, "key")
	}
	if tok.Header.JWK.Thumbprint() != c.Confirm.JKT {
		return nil, deny(ReasonProofKey, "")
	}
	if err := tok.Verify(pub); err != nil {
		return nil, deny(ReasonProofInvalid, "signature")
	}
	var p ProofClaims
	if err := strictjson.Unmarshal(tok.Payload, &p); err != nil {
		return nil, deny(ReasonProofInvalid, "claims: %v", err)
	}
	if p.GrantHash != jose.Hash(grantCompact) {
		return nil, deny(ReasonProofInvalid, "proof is for another grant")
	}
	if p.Audience != v.Audience {
		return nil, deny(ReasonAudience, "proof audience")
	}
	if p.ID == "" {
		return nil, deny(ReasonProofInvalid, "jti")
	}
	maxAge := v.ProofMaxAge
	if maxAge == 0 {
		maxAge = DefaultProofMaxAge
	}
	skew := v.Skew
	if skew == 0 {
		skew = DefaultSkew
	}
	now := v.now()
	iat := time.Unix(p.IssuedAt, 0)
	if now.Sub(iat) > maxAge || iat.Sub(now) > skew {
		return nil, deny(ReasonProofStale, "")
	}
	return &p, nil
}

// Verify performs the complete check for one use: grant, proof of possession,
// proof replay and use counting. On success exactly one use has been consumed.
func (v *Verifier) Verify(ctx context.Context, grantCompact, proofCompact string, exp Expect) (*Claims, error) {
	c, err := v.Inspect(grantCompact, exp)
	if err != nil {
		return nil, err
	}
	p, err := v.CheckProof(grantCompact, proofCompact, c)
	if err != nil {
		return nil, err
	}
	if v.Replay == nil {
		return nil, deny(ReasonUnavailable, "no replay store configured")
	}
	maxAge := v.ProofMaxAge
	if maxAge == 0 {
		maxAge = DefaultProofMaxAge
	}
	// A proof is single use for this audience.
	if _, ok, err := v.Replay.Consume(ctx, "pop:"+v.Audience+":"+p.ID, 1, v.now().Add(2*maxAge)); err != nil {
		return nil, deny(ReasonUnavailable, "%v", err)
	} else if !ok {
		return nil, deny(ReasonReplay, "")
	}
	if _, ok, err := v.Replay.Consume(ctx, "use:"+c.ID, c.MaxUses, time.Unix(c.Expires, 0).Add(time.Minute)); err != nil {
		return nil, deny(ReasonUnavailable, "%v", err)
	} else if !ok {
		return nil, deny(ReasonExhausted, "")
	}
	return c, nil
}

// MemoryReplay is an in-process ReplayStore. It is correct for a single
// enforcement point (one connector); components that run as several instances
// must share a consistent store instead.
type MemoryReplay struct {
	mu      sync.Mutex
	entries map[string]*replayEntry
	Clock   func() time.Time
	lastGC  time.Time
}

type replayEntry struct {
	uses    int
	max     int
	expires time.Time
}

// NewMemoryReplay returns an empty store.
func NewMemoryReplay() *MemoryReplay {
	return &MemoryReplay{entries: map[string]*replayEntry{}}
}

// Consume implements ReplayStore.
func (m *MemoryReplay) Consume(_ context.Context, key string, maxUses int, expires time.Time) (int, bool, error) {
	now := time.Now()
	if m.Clock != nil {
		now = m.Clock()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now.Sub(m.lastGC) > time.Minute {
		for k, e := range m.entries {
			if now.After(e.expires) {
				delete(m.entries, k)
			}
		}
		m.lastGC = now
	}
	e := m.entries[key]
	if e == nil {
		// The limit recorded by the first use wins; a later caller cannot
		// raise it.
		e = &replayEntry{expires: expires, max: maxUses}
		m.entries[key] = e
	}
	if e.uses >= e.max {
		return e.uses, false, nil
	}
	e.uses++
	return e.uses, true, nil
}
