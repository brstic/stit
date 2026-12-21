package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/devidp"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/signer"
)

// consoleClient is the OIDC client id of the console.
const consoleClient = "stit-console"

// signIn is the demo's sign-in: the development identity provider with the
// people of the harness in it, and the verification of the tokens it issues.
//
// While the demo is being seeded it also accepts the fixed tokens of the
// harness, because the seed speaks to the API as those people. Once the
// server listens, only tokens the identity provider signed are accepted.
type signIn struct {
	h      *control.Harness
	idp    *devidp.Provider
	oidc   *authn.OIDC
	static authn.Authenticator
	open   atomic.Bool
	users  []demoUser
}

type demoUser struct {
	Subject    string   `json:"subject"`
	Name       string   `json:"name"`
	Groups     []string `json:"groups"`
	Roles      []string `json:"roles"`
	StitRoles  []string `json:"stitRoles"`
	StrongAuth bool     `json:"strongAuth"`
}

func displayName(subject string) string {
	r := []rune(subject)
	if len(r) == 0 || !unicode.IsLetter(r[0]) || strings.ContainsAny(subject, "0123456789") {
		return subject
	}
	r[0] = unicode.ToUpper(r[0])
	return string(r)
}

func newSignIn(h *control.Harness, issuer string) (*signIn, error) {
	s := &signIn{h: h, static: h.Server.Auth}
	s.open.Store(true)
	var users []devidp.User
	listed := map[string]bool{}
	for _, p := range h.Tokens {
		if p.Tenant != tenant {
			continue
		}
		name := displayName(p.Subject)
		if listed[p.Tenant+"/"+p.Subject] {
			continue // the harness has a second session of one person
		}
		listed[p.Tenant+"/"+p.Subject] = true
		users = append(users, devidp.User{Subject: p.Subject, Name: name, Tenant: p.Tenant, Groups: p.Groups, Roles: p.Roles, StitRoles: p.StitRoles, AMR: p.AMR, Risk: p.Risk})
		s.users = append(s.users, demoUser{Subject: p.Subject, Name: name, Groups: orEmpty(p.Groups), Roles: orEmpty(p.Roles), StitRoles: orEmpty(p.StitRoles), StrongAuth: p.StrongAuth()})
	}
	// People with an administrative role first, in the order of the roles in
	// the specification; then everybody else by name.
	rank := func(u demoUser) int {
		order := []string{authn.RoleServiceOwner, authn.RoleSecurityReviewer, authn.RoleOperator, authn.RoleAuditor, authn.RoleBreakGlass}
		if len(u.StitRoles) != 1 {
			return len(order) + len(u.StitRoles)
		}
		for i, r := range order {
			if u.StitRoles[0] == r {
				return i
			}
		}
		return len(order)
	}
	sort.Slice(s.users, func(i, j int) bool {
		a, b := s.users[i], s.users[j]
		if (len(a.StitRoles) > 0) != (len(b.StitRoles) > 0) {
			return len(a.StitRoles) > 0
		}
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra < rb
		}
		return a.Subject < b.Subject
	})

	idp, err := devidp.New(issuer, users)
	if err != nil {
		return nil, err
	}
	idp.Clock = h.Now
	// Privileged changes ask for a sign-in of the last 15 minutes anyway;
	// the token itself may live for the length of a working session.
	idp.TokenTTL = sessionLength
	s.idp = idp

	// Discovery and the key set are read from the provider in process, so
	// verification does not depend on the listener being up.
	client := &http.Client{Transport: inProcess{prefix: strings.TrimSuffix(issuer, "/"), handler: idp.Handler()}}
	if s.oidc, err = authn.NewOIDC(context.Background(), issuer, consoleClient, client, h.Now); err != nil {
		return nil, err
	}
	s.oidc.DefaultRisk = "low"
	return s, nil
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *signIn) closeStatic() { s.open.Store(false) }

// Verify implements authn.Authenticator.
func (s *signIn) Verify(ctx context.Context, raw string) (*authn.Principal, error) {
	if raw == "" {
		return nil, authn.ErrNoToken
	}
	if s.open.Load() && strings.HasPrefix(raw, "token-") {
		return s.static.Verify(ctx, raw)
	}
	return s.oidc.Verify(ctx, raw)
}

// inProcess answers requests for the issuer's own URLs from its handler.
type inProcess struct {
	prefix  string
	handler http.Handler
}

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	full := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	if !strings.HasPrefix(full, t.prefix+"/") {
		return nil, errors.New("stit-demo: the identity provider is only reachable in process")
	}
	req := r.Clone(r.Context())
	req.URL.Path = strings.TrimPrefix(full, t.prefix)
	req.RequestURI = ""
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// ---- demo-only endpoints -----------------------------------------------------
//
// Nothing below exists in a real installation. There the console holds no
// keys: a person's device key lives in their device and their approval is
// signed by their hardware key.

func (s *signIn) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /demo/config", s.config)
	mux.HandleFunc("GET /demo/users", s.listUsers)
	mux.HandleFunc("POST /demo/proof", s.proof)
	mux.HandleFunc("POST /demo/approval-signature", s.approvalSignature)
}

func demoJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Stit-Demo-Only", "true")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// demoError uses the envelope of the control API so the console has one way
// of reading failures.
func demoError(w http.ResponseWriter, status int, code, message string) {
	demoJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": message, "status": status, "requestId": grant.NewID()}})
}

func (s *signIn) config(w http.ResponseWriter, _ *http.Request) {
	demoJSON(w, http.StatusOK, map[string]any{
		"demo":   true,
		"tenant": tenant,
		// Relative: the console resolves it against its own origin, which is
		// also what makes the Vite development proxy work.
		"oidc":            map[string]string{"issuer": "/idp", "clientId": consoleClient},
		"proof":           "/demo/proof",
		"approvalSigning": "/demo/approval-signature",
	})
}

func (s *signIn) listUsers(w http.ResponseWriter, _ *http.Request) {
	demoJSON(w, http.StatusOK, map[string]any{"users": s.users})
}

func (s *signIn) caller(w http.ResponseWriter, r *http.Request) (*authn.Principal, string, bool) {
	raw := authn.Bearer(r)
	p, err := s.oidc.Verify(r.Context(), raw)
	if err != nil {
		demoError(w, http.StatusUnauthorized, "token_rejected", "the token was not accepted")
		return nil, "", false
	}
	if _, ok := s.h.Devices[p.Subject]; !ok {
		demoError(w, http.StatusNotFound, "no_demo_device", "the demo holds no device key for this account")
		return nil, "", false
	}
	return p, raw, true
}

// proof stands in for the person's device: it proves possession of the
// harness device key of the signed-in user, bound to the token they hold.
func (s *signIn) proof(w http.ResponseWriter, r *http.Request) {
	p, raw, ok := s.caller(w, r)
	if !ok {
		return
	}
	proof, err := grant.Prove(raw, control.ProofAudience, s.h.Devices[p.Subject], s.h.Now())
	if err != nil {
		demoError(w, http.StatusInternalServerError, "internal", "the proof could not be made")
		return
	}
	demoJSON(w, http.StatusOK, map[string]string{"proof": proof})
}

// approvalSignature stands in for the reviewer's hardware key: the
// independent signer of the harness accepts an approval only with a signature
// of the key it has pinned for that person.
func (s *signIn) approvalSignature(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.caller(w, r)
	if !ok {
		return
	}
	var b struct {
		Environment string `json:"environment"`
		Hash        string `json:"hash"`
	}
	raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10))
	if json.Unmarshal(raw, &b) != nil || !strings.HasPrefix(b.Hash, "sha256:") {
		demoError(w, http.StatusBadRequest, "body_malformed", "environment and the reviewed hash are required")
		return
	}
	if b.Environment == "" {
		b.Environment = environment
	}
	demoJSON(w, http.StatusOK, map[string]string{"signature": signer.SignApproval(p.Tenant, b.Environment, b.Hash, s.h.Devices[p.Subject])})
}
