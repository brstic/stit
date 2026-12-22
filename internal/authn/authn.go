// Package authn turns a bearer token from the organisation's identity
// provider into a verified principal. Verification uses the standard OIDC
// library; the issuer and its key set come from configuration, never from the
// token being verified.
package authn

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/brstic/stit/internal/decision"
)

// Administrative roles (specification §7.1).
const (
	RoleServiceOwner     = "service-owner"
	RoleSecurityReviewer = "security-reviewer"
	RoleOperator         = "operator"
	RoleAuditor          = "auditor"
	RoleBreakGlass       = "break-glass"
)

// Principal is a verified caller of the control API.
type Principal struct {
	Tenant    string
	Subject   string
	Name      string
	Groups    []string
	Roles     []string
	StitRoles []string
	AMR       []string
	AuthTime  time.Time
	Risk      string
	Expires   time.Time
}

// HasRole reports whether the principal holds an administrative role.
func (p *Principal) HasRole(role string) bool {
	for _, r := range p.StitRoles {
		if r == role {
			return true
		}
	}
	return false
}

// StrongAuth reports whether the session was established with a phishing
// resistant method (a passkey or hardware key).
func (p *Principal) StrongAuth() bool {
	for _, m := range p.AMR {
		switch m {
		case "hwk", "fido", "webauthn", "swk", "pop":
			return true
		}
	}
	return false
}

// Fresh reports whether authentication happened within max.
func (p *Principal) Fresh(now time.Time, max time.Duration) bool {
	return !p.AuthTime.IsZero() && now.Sub(p.AuthTime) <= max && !p.AuthTime.After(now.Add(time.Minute))
}

// Identity converts the principal to the form the decision engine uses.
func (p *Principal) Identity(environment string) decision.Identity {
	return decision.Identity{
		Verified: true, Tenant: p.Tenant, Environment: environment, Subject: p.Subject,
		Groups: p.Groups, Roles: p.Roles, AuthTime: p.AuthTime, Risk: p.Risk,
	}
}

var (
	ErrNoToken      = errors.New("authn: bearer token required")
	ErrInvalidToken = errors.New("authn: token rejected")
	// ErrUnavailable means that nobody can say now whether the token is good:
	// the identity provider, or its key set, cannot be reached. Tokens signed
	// with a key that is already known are not affected.
	ErrUnavailable = errors.New("authn: identity provider unavailable")
)

// Authenticator verifies a raw token.
type Authenticator interface {
	Verify(ctx context.Context, rawToken string) (*Principal, error)
}

// OIDC verifies ID tokens of one pinned issuer and audience.
type OIDC struct {
	verifier *oidc.IDTokenVerifier
	// DefaultRisk is used when the provider sends no risk signal. Leave it
	// empty to treat an absent signal as unknown (which policy treats as
	// high).
	DefaultRisk string
}

// NewOIDC discovers the issuer's configuration. client may be nil.
func NewOIDC(ctx context.Context, issuer, audience string, client *http.Client, now func() time.Time) (*OIDC, error) {
	if client != nil {
		ctx = oidc.ClientContext(ctx, client)
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	return &OIDC{verifier: provider.Verifier(&oidc.Config{
		ClientID:             audience,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256, oidc.EdDSA},
		Now:                  now,
	})}, nil
}

type tokenClaims struct {
	Name      string   `json:"name"`
	Tenant    string   `json:"stit_tenant"`
	Groups    []string `json:"groups"`
	Roles     []string `json:"roles"`
	StitRoles []string `json:"stit_roles"`
	AMR       []string `json:"amr"`
	AuthTime  int64    `json:"auth_time"`
	Risk      string   `json:"stit_risk"`
}

// Verify implements Authenticator.
func (o *OIDC) Verify(ctx context.Context, raw string) (*Principal, error) {
	if raw == "" {
		return nil, ErrNoToken
	}
	tok, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		// The library offers this case only as text.
		if strings.Contains(err.Error(), "fetching keys") {
			return nil, ErrUnavailable
		}
		return nil, ErrInvalidToken
	}
	var c tokenClaims
	if err := tok.Claims(&c); err != nil || tok.Subject == "" || c.Tenant == "" {
		return nil, ErrInvalidToken
	}
	p := &Principal{
		Tenant: c.Tenant, Subject: tok.Subject, Name: c.Name, Groups: c.Groups, Roles: c.Roles,
		StitRoles: c.StitRoles, AMR: c.AMR, Risk: c.Risk, Expires: tok.Expiry,
	}
	if c.AuthTime > 0 {
		p.AuthTime = time.Unix(c.AuthTime, 0)
	}
	if p.Risk == "" {
		p.Risk = o.DefaultRisk
	}
	return p, nil
}

// Eventual verifies nobody until the identity provider has been reached once,
// so that a service can start, and do all its work that needs no sign-in,
// while the provider is down.
type Eventual struct{ v atomic.Pointer[OIDC] }

// Set provides the verifier.
func (e *Eventual) Set(v *OIDC) { e.v.Store(v) }

// Ready reports whether the provider has been reached.
func (e *Eventual) Ready() bool { return e.v.Load() != nil }

// Verify implements Authenticator.
func (e *Eventual) Verify(ctx context.Context, raw string) (*Principal, error) {
	if raw == "" {
		return nil, ErrNoToken
	}
	v := e.v.Load()
	if v == nil {
		return nil, ErrUnavailable
	}
	return v.Verify(ctx, raw)
}

// Bearer extracts the token from an Authorization header. Tokens are never
// accepted from the query string.
func Bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Static is an Authenticator backed by a fixed table. Unit tests use it.
type Static map[string]*Principal

// Verify implements Authenticator.
func (s Static) Verify(_ context.Context, raw string) (*Principal, error) {
	if raw == "" {
		return nil, ErrNoToken
	}
	p, ok := s[raw]
	if !ok {
		return nil, ErrInvalidToken
	}
	c := *p
	return &c, nil
}
