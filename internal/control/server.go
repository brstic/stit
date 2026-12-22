// Package control is the control plane: the registry of policy revisions,
// approvals and releases, the staged rollout of signed bundles, sessions and
// revocation, the exposure view and the audit trail.
//
// It is deliberately not on the data path. Enforcement points evaluate policy
// locally from the last bundle they verified; if the control plane is down,
// existing rules keep working until their bundle expires, and nothing new can
// be granted.
package control

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/brstic/stit/internal/anomaly"
	"github.com/brstic/stit/internal/lease"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/signer"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/turns"
)

// Cosigner adds the independent second signature to a bundle.
type Cosigner interface {
	Cosign(ctx context.Context, req signer.Request) (*dsse.Envelope, error)
}

// Config are the tunables of the control plane.
type Config struct {
	TrustDomain string
	// Issuer is the grant issuer id enforcement points pin.
	Issuer string
	// BundleTTL is how long a bundle authorises anything without a refresh.
	BundleTTL time.Duration
	// LeaseTTL bounds how long a critical service keeps running without the
	// control plane.
	LeaseTTL time.Duration
	// Stages are the rollout percentages.
	Stages []int
	// Soak is the minimum time a stage must stay healthy before the next.
	Soak time.Duration
	// SilenceHalt halts a rollout when an instance that was given the
	// candidate stops reporting for this long.
	SilenceHalt time.Duration
	// MinAgentVersion is written into every bundle.
	MinAgentVersion string
	// PrivilegedFreshness is how recent authentication must be for a
	// privileged change.
	PrivilegedFreshness time.Duration
	// RefusalHalt stops a rollout when instances on the candidate refuse
	// markedly more than instances on the stable policy: at least
	// MinEvents on the candidate, a refusal share above Floor, and more than
	// Factor times the stable share. Zero values take the defaults (200
	// events, 10 %, 3x); MinEvents below zero turns the check off.
	// Also a rise of the share by Rise (0.005: half a percentage point) stops
	// it, once RiseMinEvents (2000) events on each side show it is no chance;
	// Rise below zero turns this second rule off. It also holds for the
	// applications' failures.
	RefusalHalt struct {
		MinEvents int64
		Floor     float64
		Factor    float64

		Rise          float64
		RiseMinEvents int64
	}
	// LatencyHalt stops a rollout when decisions on the candidate take
	// longer: with at least MinSamples decisions, a p99 above Floor and more
	// than Growth above the p99 the same instances had before, and above that
	// of instances still on the stable policy. Zero values take the defaults
	// (2000 decisions, 5 ms, 20 %); MinSamples below zero turns it off. The
	// same limits hold for the applications' response times.
	LatencyHalt struct {
		MinSamples int64
		Floor      time.Duration
		Growth     float64
	}
	// AnomalyOff turns the automatic anomaly reaction off (findings are not
	// produced, no budget is reduced).
	AnomalyOff bool
	// AuditExport keeps events the SIEM has not taken out of retention.
	AuditExport bool
	// MaxDelegationDepth bounds chains of delegated tasks.
	MaxDelegationDepth int
	// Relays are the relay addresses handed to clients.
	Relays []string
	// SCIMTokens maps the SHA-256 (hex) of a provisioning token to the
	// organisation it provisions. Empty turns SCIM off.
	SCIMTokens map[string]string
	// ApprovalOrigin is the origin of the approval page (SurfaceHandler).
	// With it operations are approved there and nowhere else.
	ApprovalOrigin string
	// WebAuthn turns on passkeys (step-up for privileged changes) for the
	// console at these origins. Nil turns them off.
	WebAuthn *WebAuthnConfig
	// TenantEnvironments lists the environments of each organisation; a
	// deprovisioned user is cut off in all of them (default: production).
	TenantEnvironments map[string][]string
	// Organisations is what is on record about each organisation.
	Organisations map[string]Organisation
}

// Organisation is what people see about their organisation.
type Organisation struct {
	Name         string   `json:"name"`
	Owner        string   `json:"owner,omitempty"`
	Region       string   `json:"region,omitempty"`
	Environments []string `json:"environments,omitempty"`
	// RetentionDays is how long the audit events are kept, 0 for ever.
	RetentionDays int `json:"retentionDays"`
}

func (c *Config) defaults() {
	if c.Issuer == "" {
		c.Issuer = "stit-control"
	}
	if c.BundleTTL == 0 {
		c.BundleTTL = 15 * time.Minute
	}
	if c.LeaseTTL == 0 || c.LeaseTTL > lease.MaxTTL {
		c.LeaseTTL = lease.MaxTTL
	}
	if len(c.Stages) == 0 {
		c.Stages = []int{5, 25, 100}
	}
	if c.SilenceHalt == 0 {
		c.SilenceHalt = 45 * time.Second
	}
	if c.MinAgentVersion == "" {
		c.MinAgentVersion = "0.1.0"
	}
	if c.PrivilegedFreshness == 0 {
		c.PrivilegedFreshness = 15 * time.Minute
	}
	if c.MaxDelegationDepth == 0 {
		c.MaxDelegationDepth = 3
	}
}

// Keys are the control plane's signing keys.
type Keys struct {
	Grant      *keys.Key
	Lease      *keys.Key
	Revocation *keys.Key
	Bundle     *keys.Key
	Audit      *keys.Key
	// FormerAudit are public halves of audit keys used before: what they
	// signed stays part of the trail.
	FormerAudit map[string]ed25519.PublicKey
}

// Server is the control plane.
type Server struct {
	Config   Config
	Store    store.Store
	Auth     authn.Authenticator
	Keys     Keys
	Cosigner Cosigner
	// Anchor is the independent store of audit checkpoints (may be nil).
	Anchor audit.Anchor
	// Peer extracts the workload identity of a caller on the instance API.
	// The default reads the verified client certificate.
	Peer  func(*http.Request) (identity.ID, error)
	Clock func() time.Time
	Log   *slog.Logger

	// self names this replica among those that share the store.
	self string
	// deaf is set while signals of other replicas may be missed.
	deaf atomic.Bool

	hub       hub
	engines   engineCache
	anomalies detectors
	calc      *turns.Queue // see calculations
	statsMu   sync.Mutex
	stats     map[string]int64
	mintMu    sync.Mutex
}

// New prepares a server.
func New(cfg Config, st store.Store, auth authn.Authenticator, k Keys, cosigner Cosigner) *Server {
	cfg.defaults()
	s := &Server{self: grant.NewID(), Config: cfg, Store: st, Auth: auth, Keys: k, Cosigner: cosigner, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	s.Peer = func(r *http.Request) (identity.ID, error) {
		if r.TLS == nil {
			return identity.ID{}, errors.New("control: the instance API requires mutual TLS")
		}
		return identity.PeerID(*r.TLS, cfg.TrustDomain)
	}
	return s
}

func (s *Server) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func (s *Server) issuer() *grant.Issuer {
	return &grant.Issuer{ID: s.Config.Issuer, KeyID: s.Keys.Grant.ID, Key: s.Keys.Grant.Signer(), Clock: s.now}
}

// ---- errors ----------------------------------------------------------------

// apiError is a failure with a stable code.
type apiError struct {
	Status  int
	Code    string
	Message string
	Extra   map[string]any
	Retry   time.Duration
}

func (e *apiError) Error() string { return e.Code + ": " + e.Message }

func fail(status int, code, format string, a ...any) *apiError {
	return &apiError{Status: status, Code: code, Message: fmt.Sprintf(format, a...)}
}

var (
	errNotFound  = fail(http.StatusNotFound, "not_found", "no such resource")
	errForbidden = fail(http.StatusForbidden, "forbidden", "this role may not do that")
)

func mapError(err error) *apiError {
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		return ae
	case errors.Is(err, store.ErrNotFound):
		return errNotFound
	case errors.Is(err, store.ErrConflict):
		return fail(http.StatusConflict, "conflict", "the resource changed or already exists")
	case errors.Is(err, store.ErrSelfApproval):
		return fail(http.StatusForbidden, "self_approval", "the author of a change cannot approve it")
	case errors.Is(err, store.ErrBusy):
		return &apiError{Status: http.StatusServiceUnavailable, Code: "busy", Message: "the control plane is busy; try again", Retry: 5 * time.Second}
	case errors.Is(err, authn.ErrNoToken):
		return fail(http.StatusUnauthorized, "authentication_required", "a bearer token is required")
	case errors.Is(err, authn.ErrUnavailable):
		return &apiError{Status: http.StatusServiceUnavailable, Code: "identity_provider_unavailable", Message: "the identity provider cannot be reached; nobody can be signed in now", Retry: 10 * time.Second}
	case errors.Is(err, authn.ErrInvalidToken):
		return fail(http.StatusUnauthorized, "token_rejected", "the token was not accepted")
	}
	return fail(http.StatusInternalServerError, "internal", "the request could not be completed")
}

// ---- request plumbing ------------------------------------------------------

type reqCtx struct {
	w    http.ResponseWriter
	r    *http.Request
	id   string
	p    *authn.Principal
	body []byte
	env  string
}

type response struct {
	Status int
	Body   any
	Header map[string]string
}

func ok(body any) (*response, error) { return &response{Status: http.StatusOK, Body: body}, nil }
func authnBearer(c *reqCtx) string   { return authn.Bearer(c.r) }

func created(body any) (*response, error) {
	return &response{Status: http.StatusCreated, Body: body}, nil
}
func accepted(body any) (*response, error) {
	return &response{Status: http.StatusAccepted, Body: body}, nil
}

type handler func(c *reqCtx) (*response, error)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const maxBody = 4 << 20

func (s *Server) writeError(w http.ResponseWriter, id string, e *apiError) {
	s.count("refused:" + e.Code)
	body := map[string]any{"code": e.Code, "message": e.Message, "status": e.Status, "requestId": id}
	for k, v := range e.Extra {
		body[k] = v
	}
	if e.Retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((e.Retry+time.Second-1)/time.Second)))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	json.NewEncoder(w).Encode(map[string]any{"error": body})
}

func writeJSON(w http.ResponseWriter, status int, header map[string]string, body any) []byte {
	raw, err := json.Marshal(body)
	if err != nil {
		raw = []byte(`{"error":{"code":"internal"}}`)
		status = http.StatusInternalServerError
	}
	for k, v := range header {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(raw)
	return raw
}

// urgentWork are the requests that take rights away or stop something. They
// get through when other requests occupy the database (store.Urgent), like
// the sync that carries their effect to the enforcement points.
var urgentWork = map[string]bool{
	"POST /v1/sessions/{id}/revoke":      true,
	"POST /v1/subjects/{subject}/revoke": true,
	"POST /v1/keys/{kid}/revoke":         true,
	"POST /v1/workloads/{name}/revoke":   true,
	"POST /v1/delegations/{id}/revoke":   true,
	"POST /v1/incidents/{id}/contain":    true,
	"POST /v1/releases/{id}/halt":        true,
	"POST /v1/recovery/reconcile":        true,
	"GET /v1/revocations":                true,
}

// user wraps a handler of the administrative API: request id, bearer
// authentication, body limit and - for requests that change something -
// idempotency keyed by organisation, subject, method and path.
func (s *Server) user(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &reqCtx{w: w, r: r, id: grant.NewID()}
		w.Header().Set("Stit-Request-Id", c.id)
		// Credentials never travel in the query string.
		for k := range r.URL.Query() {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "token") || lk == "grant" || lk == "proof" || lk == "authorization" {
				s.writeError(w, c.id, fail(http.StatusBadRequest, "credential_in_query", "credentials are not accepted in the query string"))
				return
			}
		}
		p, err := s.Auth.Verify(r.Context(), authn.Bearer(r))
		if err != nil {
			s.writeError(w, c.id, mapError(err))
			return
		}
		c.p = p
		r = r.WithContext(store.For(r.Context(), p.Tenant))
		c.r = r
		if urgentWork[r.Pattern] {
			r = r.WithContext(store.Urgent(r.Context()))
			c.r = r
		}
		c.env = r.URL.Query().Get("environment")
		if c.env == "" {
			c.env = "production"
		}
		if !nameRe.MatchString(c.env) || !nameRe.MatchString(p.Tenant) {
			s.writeError(w, c.id, fail(http.StatusBadRequest, "invalid_name", "invalid environment or organisation name"))
			return
		}
		// A sign-in that predates the revocation of its subject is as dead
		// as the sessions it opened: the person signs in again, the thief
		// cannot.
		if err := s.subjectLive(r.Context(), p, c.env); err != nil {
			s.writeError(w, c.id, mapError(err))
			return
		}
		if newWork[r.Pattern] {
			if err := s.consistent(r.Context(), p.Tenant, c.env); err != nil {
				s.writeError(w, c.id, mapError(err))
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			c.body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
			if err != nil {
				s.writeError(w, c.id, fail(http.StatusRequestEntityTooLarge, "body_too_large", "the request body is too large"))
				return
			}
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || r.Method == http.MethodGet {
			s.finish(c, h)
			return
		}
		if len(key) > 128 {
			s.writeError(w, c.id, fail(http.StatusBadRequest, "invalid_idempotency_key", "the idempotency key is too long"))
			return
		}
		sum := sha256.Sum256(append([]byte(r.URL.RequestURI()+"\n"), c.body...))
		ik := store.IdemKey{Tenant: p.Tenant, Subject: p.Subject, Method: r.Method, Key: key}
		state, rec, err := s.Store.IdempotencyBegin(r.Context(), ik, hex.EncodeToString(sum[:]))
		if err != nil {
			s.writeError(w, c.id, mapError(err))
			return
		}
		switch state {
		case store.IdemReplay:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Stit-Idempotent-Replay", "true")
			w.WriteHeader(rec.Status)
			w.Write(rec.Response)
		case store.IdemMismatch:
			s.writeError(w, c.id, fail(http.StatusConflict, "idempotency_key_reused", "this idempotency key was used with a different request"))
		case store.IdemInProgress:
			s.writeError(w, c.id, fail(http.StatusConflict, "request_in_progress", "a request with this idempotency key is still running"))
		default:
			status, raw := s.finish(c, h)
			// Only definite outcomes are remembered. After a 5xx the client
			// may retry and the request runs again.
			if status < 500 {
				s.Store.IdempotencyFinish(r.Context(), ik, store.IdemRecord{Status: status, Response: raw})
			} else {
				s.Store.IdempotencyAbort(r.Context(), ik)
			}
		}
	}
}

func (s *Server) finish(c *reqCtx, h handler) (int, []byte) {
	resp, err := h(c)
	if err != nil {
		e := mapError(err)
		if e.Status >= 500 {
			s.Log.Error("request failed", "requestId", c.id, "path", c.r.URL.Path, "error", err)
		}
		rec := &recorder{ResponseWriter: c.w}
		s.writeError(rec, c.id, e)
		if refusedWork(c.r.Method, e.Status) {
			s.observe(c.r.Context(), c.p.Tenant, c.env, anomaly.Identity, c.p.Subject, "refused", 1)
		}
		return e.Status, rec.buf
	}
	s.count(fmt.Sprintf("api:%dxx", resp.Status/100))
	return resp.Status, writeJSON(c.w, resp.Status, resp.Header, resp.Body)
}

func (s *Server) count(key string) {
	s.statsMu.Lock()
	if s.stats == nil {
		s.stats = map[string]int64{}
	}
	s.stats[key]++
	s.statsMu.Unlock()
}

// Stats returns counters: "api:2xx" for answered requests and
// "refused:<code>" for every refusal of the user and instance APIs.
func (s *Server) Stats() map[string]int64 {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	out := make(map[string]int64, len(s.stats))
	for k, v := range s.stats {
		out[k] = v
	}
	return out
}

// refusedWork reports whether a status is a refusal of something the caller
// asked to be done: the signal the anomaly detector counts per identity.
func refusedWork(method string, status int) bool {
	return method != http.MethodGet && method != http.MethodHead && (status == http.StatusForbidden || status == http.StatusTooManyRequests)
}

type recorder struct {
	http.ResponseWriter
	buf []byte
}

func (r *recorder) Write(b []byte) (int, error) {
	r.buf = append(r.buf, b...)
	return r.ResponseWriter.Write(b)
}

func (c *reqCtx) decode(v any) error {
	if len(c.body) == 0 {
		return fail(http.StatusBadRequest, "body_required", "a JSON body is required")
	}
	dec := json.NewDecoder(strings.NewReader(string(c.body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fail(http.StatusBadRequest, "body_malformed", "the body is not valid: %v", err)
	}
	return nil
}

// need requires one of the administrative roles.
func (c *reqCtx) need(roles ...string) error {
	for _, r := range roles {
		if c.p.HasRole(r) {
			return nil
		}
	}
	return errForbidden
}

var adminRoles = []string{authn.RoleServiceOwner, authn.RoleSecurityReviewer, authn.RoleOperator, authn.RoleAuditor}

// privileged requires a role plus a phishing resistant, recent sign-in.
func (s *Server) privileged(c *reqCtx, roles ...string) error {
	if err := c.need(roles...); err != nil {
		return err
	}
	return s.strong(c, s.Config.PrivilegedFreshness, true, "this change")
}

// strong requires that the person proved a phishing resistant key within
// window: to STIT itself, or to the identity provider if its word is good
// enough. Administrators' changes can be set not to rely on that word
// (WebAuthnConfig.Required).
func (s *Server) strong(c *reqCtx, window time.Duration, administrative bool, what string) error {
	if w := s.Config.WebAuthn; w != nil {
		if s.steppedUpWith(c, window) != "" {
			return nil
		}
		if w.Required && administrative {
			return fail(http.StatusForbidden, "strong_authentication_required", "%s requires confirmation with a passkey registered in STIT", what)
		}
	}
	if !c.p.StrongAuth() {
		return fail(http.StatusForbidden, "strong_authentication_required", "%s requires a passkey or hardware key sign-in", what)
	}
	if !c.p.Fresh(s.now(), window) {
		return fail(http.StatusForbidden, "fresh_authentication_required", "sign in again: %s requires a recent sign-in", what)
	}
	return nil
}

func (c *reqCtx) envFrom(bodyEnv string) (string, error) {
	if bodyEnv == "" {
		return c.env, nil
	}
	if !nameRe.MatchString(bodyEnv) {
		return "", fail(http.StatusBadRequest, "invalid_name", "invalid environment name")
	}
	return bodyEnv, nil
}

// auditEvent builds an audit record for an action of the caller.
func (c *reqCtx) audit(action, resource, outcome, reason string, detail any) *store.AuditEvent {
	e := &store.AuditEvent{Source: "control", Actor: c.p.Subject, Action: action, Resource: resource, Outcome: outcome, Reason: reason, TraceID: c.id}
	if detail != nil {
		e.Detail, _ = json.Marshal(detail)
	}
	return e
}

// ---- wake-ups for long polling instances -----------------------------------

type hub struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

func (h *hub) wait(key string) <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ch == nil {
		h.ch = map[string]chan struct{}{}
	}
	c, ok := h.ch[key]
	if !ok {
		c = make(chan struct{})
		h.ch[key] = c
	}
	return c
}

func (h *hub) wake(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c, ok := h.ch[key]; ok {
		close(c)
		delete(h.ch, key)
	}
}

// wakeAll is for the moment after which a signal may have been missed.
func (h *hub) wakeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.ch {
		close(c)
	}
	h.ch = nil
}

// wake tells the instances waiting here and at every other replica that there
// is something new for them.
func (s *Server) wake(key string) {
	s.hub.wake(key)
	w, ok := s.Store.(store.Waker)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(store.Urgent(context.Background()), 2*time.Second)
	defer cancel()
	if err := w.Announce(ctx, s.self, key); err != nil {
		s.Log.Warn("the other replicas were not told; their instances notice when they ask again", "error", err)
	}
}

// deafWait is how long an instance is held while signals may be missed.
const deafWait = 2 * time.Second

// ListenToReplicas wakes instances waiting here for what happens at other
// replicas, until ctx ends. Whoever runs one replica alone needs it not.
func (s *Server) ListenToReplicas(ctx context.Context) {
	w, ok := s.Store.(store.Waker)
	if !ok {
		return
	}
	s.deaf.Store(true)
	w.Listen(ctx, s.self, s.hub.wake, func(up bool) {
		if s.deaf.Swap(!up) == up {
			if up {
				s.Log.Info("signals of other replicas arrive")
			} else {
				s.Log.Warn("signals of other replicas do not arrive; instances are held for seconds only")
			}
			s.hub.wakeAll()
		}
	})
}

// ---- compiled policy cache -------------------------------------------------

type engineCache struct {
	mu sync.Mutex
	m  map[string]*compile.Result
}

// released returns the policy a rollout names if it was compiled before. The
// hash decides, not the number: after a restore a number can come again with
// another content.
func (c *engineCache) released(tenant, env string, ref *PolicyRef) *compile.Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[tenant+"/"+env+"/"+ref.Hash]
}

func (c *engineCache) get(tenant, env string, rev *store.Revision) (*compile.Result, error) {
	key := tenant + "/" + env + "/" + rev.Hash
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.m[key]; ok {
		return r, nil
	}
	res, err := compile.Source(tenant, env, []byte(rev.Source))
	if err != nil {
		return nil, err
	}
	if c.m == nil || len(c.m) > 256 {
		c.m = map[string]*compile.Result{}
	}
	c.m[key] = res
	return res, nil
}

// ---- routes ----------------------------------------------------------------

// Handler returns the administrative API (bearer authenticated).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.calc = turns.New(calcPlaces(runtime.GOMAXPROCS(0)))
	h := func(pattern string, fn handler) {
		if calculations[pattern] {
			fn = s.inTurn(fn)
		}
		mux.HandleFunc(pattern, s.user(fn))
	}

	if len(s.Config.SCIMTokens) > 0 {
		mux.Handle("/scim/v2/", s.SCIMHandler())
	}
	h("POST /v1/passkeys/register/begin", s.passkeyBeginRegistration)
	h("POST /v1/passkeys/register/finish", s.passkeyFinishRegistration)
	h("POST /v1/passkeys/stepup/begin", s.passkeyBeginAssertion)
	h("POST /v1/passkeys/stepup/finish", s.passkeyFinishAssertion)
	h("GET /v1/passkeys", s.listPasskeys)
	h("DELETE /v1/passkeys/{id}", s.removePasskey)
	h("POST /v1/subjects/{subject}/passkeys/reset", s.resetPasskeys)
	h("GET /v1/me", s.me)
	h("GET /v1/anomalies", s.getAnomalies)
	h("POST /v1/anomalies/incident", s.declareIncident)
	h("POST /v1/anomalies/learning/resume", s.resumeLearning)
	h("POST /v1/anomalies/restrictions/{id}/lift", s.liftRestriction)
	h("POST /v1/anomalies/rules", s.proposeRules)
	h("POST /v1/anomalies/rules/{id}/confirm", s.confirmRules)
	h("GET /v1/overview", s.overview)
	h("GET /v1/services", s.listServices)
	h("GET /v1/exposure/{service}", s.exposureOf)

	h("POST /v1/policies/validate", s.validatePolicy)
	h("POST /v1/policies", s.createRevision)
	h("GET /v1/policies", s.listRevisions)
	h("GET /v1/policies/{number}", s.getRevision)
	h("POST /v1/policies/{number}/approvals", s.approveRevision)
	h("GET /v1/drafts/{environment}", s.getDraft)
	h("PUT /v1/drafts/{environment}", s.putDraft)
	h("GET /v1/management", s.getManagement)
	h("PUT /v1/management", s.putManagement)

	h("POST /v1/simulations", s.simulate)
	h("POST /v1/releases", s.createRelease)
	h("GET /v1/releases", s.listReleases)
	h("GET /v1/releases/{id}", s.getRelease)
	h("POST /v1/releases/{id}/halt", s.haltRelease)

	h("POST /v1/devices", s.registerDevice)
	h("GET /v1/devices", s.listDevices)
	h("DELETE /v1/devices/{id}", s.removeDevice)
	h("POST /v1/sessions", s.openSession)
	h("GET /v1/sessions", s.listSessions)
	h("POST /v1/sessions/{id}/revoke", s.revokeSession)
	h("POST /v1/subjects/{subject}/revoke", s.revokeSubject)
	h("POST /v1/keys/{kid}/revoke", s.revokeKey)
	h("POST /v1/workloads/{name}/revoke", s.revokeWorkload)
	h("POST /v1/instances/{name}/offline-package", s.offlinePackage)
	h("GET /v1/revocations", s.revocationStatus)
	h("GET /v1/recovery", s.getRecovery)
	h("POST /v1/recovery/reconcile", s.reconcile)
	h("POST /v1/break-glass", s.breakGlass)

	h("POST /v1/operations/{name}/approvals", s.approveOperation)
	h("GET /v1/operation-approvals/{id}", s.approvalResult)
	h("POST /v1/delegations", s.createDelegation)
	h("GET /v1/delegations", s.listDelegations)
	h("POST /v1/delegations/{id}/revoke", s.revokeDelegation)

	h("GET /v1/instances", s.listInstances)
	h("GET /v1/findings", s.listFindings)
	h("GET /v1/dependencies", s.listDependencies)
	h("PUT /v1/network-inventory", s.putNetworkInventory)
	h("GET /v1/network-inventory", s.listNetworkInventory)
	h("POST /v1/evidence", s.submitEvidence)
	h("GET /v1/evidence", s.listEvidence)
	h("POST /v1/incidents", s.openIncident)
	h("GET /v1/incidents", s.listIncidents)
	h("GET /v1/incidents/{id}", s.getIncident)
	h("POST /v1/incidents/{id}/contain", s.containIncident)
	h("POST /v1/incidents/{id}/close", s.closeIncident)

	h("GET /v1/audit", s.listAudit)
	h("GET /v1/audit/verify", s.verifyAudit)
	h("POST /v1/audit/checkpoint", s.checkpointAudit)

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

// InstanceHandler returns the API enforcement points and workloads use. It
// must be served with mutual TLS.
func (s *Server) InstanceHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/sync", s.sync)
	mux.HandleFunc("POST /v1/operations/{name}/authorize", s.authorizeOperation)
	mux.HandleFunc("POST /v1/delegations/{id}/children", s.delegateChild)
	mux.HandleFunc("POST /v1/delegations/{id}/sessions", s.delegateSession)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if peer, err := s.Peer(r); err == nil {
			r = r.WithContext(store.For(r.Context(), peer.Tenant))
		}
		mux.ServeHTTP(w, r)
	})
}

// tx runs fn in a transaction of the caller's organisation.
func (s *Server) tx(c *reqCtx, fn func(store.Tx) error) error {
	return s.Store.Tx(c.r.Context(), c.p.Tenant, fn)
}

func (s *Server) me(c *reqCtx) (*response, error) {
	org := s.Config.Organisations[c.p.Tenant]
	org.Name = c.p.Tenant
	return ok(map[string]any{
		"organisation": org,
		"tenant":       c.p.Tenant, "subject": c.p.Subject, "name": c.p.Name, "groups": c.p.Groups, "roles": c.p.Roles,
		"stitRoles": c.p.StitRoles, "strongAuth": s.strong(c, s.Config.PrivilegedFreshness, true, "") == nil || !s.passkeysOnly() && c.p.StrongAuth(), "authTime": c.p.AuthTime, "environment": c.env,
	})
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}
