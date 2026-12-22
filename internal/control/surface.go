package control

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/brstic/stit/internal/approval"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/store"
)

// The approval surface: one page on an origin of its own that shows what the
// control plane holds and takes a passkey's signature over exactly that.
//
// The console and the CLI only prepare a request. If the console is taken
// over it can prepare a misleading one, but it cannot show a harmless
// operation and have another signed: the page is not its page, the challenge
// is the hash of what the page shows, and a signature made on any other
// origin is refused here.

const (
	kindApprovalRequest = "approval-request"
	approvalTTL         = 10 * time.Minute
	approvalPending     = 20 // open requests of one person
)

const (
	approvalOpen     = "pending"
	approvalGiven    = "approved"
	approvalRefused  = "refused"
	approvalOutdated = "expired"
)

// approvalRequest is what the approver is asked to confirm.
type approvalRequest struct {
	ID          string           `json:"id"`
	Environment string           `json:"environment"`
	Operation   string           `json:"operation"`
	Body        approveBody      `json:"body"`
	ParamsHash  string           `json:"paramsHash,omitempty"`
	Approver    authn.Principal  `json:"approver"`
	Expires     time.Time        `json:"expires"`
	State       string           `json:"state"`
	Approval    string           `json:"approval,omitempty"`
	Claims      *approval.Claims `json:"claims,omitempty"`
}

// challenge is the hash of everything the page shows, and of the request.
func (q *approvalRequest) challenge(tenant, origin string) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{
		"typ": "stit-operation-approval", "origin": origin, "id": q.ID, "tenant": tenant, "environment": q.Environment,
		"operation": q.Operation, "workload": q.Body.Workload, "resourceType": q.Body.Resource.Type, "resource": q.Body.Resource.ID,
		"paramsHash": q.ParamsHash, "amount": strconv.FormatInt(q.Body.Amount, 10), "intent": q.Body.Intent,
		"requester": q.Body.Requester, "approver": q.Approver.Subject, "expires": strconv.FormatInt(q.Expires.Unix(), 10),
	})
	if err != nil {
		return nil, err
	}
	cn, err := canon.Canonicalize(raw)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(cn)
	return h[:], nil
}

// surfaceParty is the relying party of the page: the keys are those of the
// console, the origin is only its own.
func (s *Server) surfaceParty() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{RPID: s.Config.WebAuthn.RPID, RPDisplayName: "STIT", RPOrigins: []string{s.Config.ApprovalOrigin}})
}

func (s *Server) hasSurface() bool { return s.Config.ApprovalOrigin != "" && s.Config.WebAuthn != nil }

// requestApproval prepares a request for the page. The caller has been
// checked like any approver.
func (s *Server) requestApproval(c *reqCtx, tx store.Tx, env, op string, b approveBody, phash string) (*approvalRequest, error) {
	if len(b.Params) == 0 && phash != "" {
		return nil, fail(http.StatusBadRequest, "params_required", "send the parameters themselves: the approver has to see them, not their hash")
	}
	keys, err := personalKeys(tx, c.p.Subject)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fail(http.StatusConflict, "passkey_none", "register a key first: operations are approved with it")
	}
	open := 0
	for after := ""; ; {
		docs, err := tx.ListDocs(kindApprovalRequest, after, 100)
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			var q approvalRequest
			if err := json.Unmarshal(d.Body, &q); err != nil {
				return nil, err
			}
			if s.now().After(q.Expires.Add(approvalTTL)) {
				if err := tx.DeleteDoc(kindApprovalRequest, d.ID); err != nil {
					return nil, err
				}
			} else if q.Approver.Subject == c.p.Subject && q.State == approvalOpen && s.now().Before(q.Expires) {
				open++
			}
		}
		if len(docs) < 100 {
			break
		}
		after = docs[len(docs)-1].ID
	}
	if open >= approvalPending {
		return nil, fail(http.StatusTooManyRequests, "too_many_requests", "you have %d approvals waiting; decide those first", open)
	}
	q := &approvalRequest{ID: grant.NewID(), Environment: env, Operation: op, Body: b, ParamsHash: phash, Approver: *c.p,
		Expires: s.now().Add(approvalTTL).Truncate(time.Second), State: approvalOpen}
	_, err = tx.PutDoc(kindApprovalRequest, q.ID, q, store.MustCreate)
	return q, err
}

func (s *Server) loadApproval(tx store.Tx, id string) (*approvalRequest, int64, error) {
	var q approvalRequest
	ver, err := tx.GetDoc(kindApprovalRequest, id, &q)
	if errors.Is(err, store.ErrNotFound) {
		return nil, 0, fail(http.StatusNotFound, "not_found", "there is no such request")
	}
	if err != nil {
		return nil, 0, err
	}
	if q.State == approvalOpen && !s.now().Before(q.Expires) {
		q.State = approvalOutdated
	}
	return &q, ver, nil
}

// approvalResult is how the console and the CLI learn of the decision.
func (s *Server) approvalResult(c *reqCtx) (*response, error) {
	var q *approvalRequest
	if err := s.tx(c, func(tx store.Tx) error {
		var err error
		q, _, err = s.loadApproval(tx, c.r.PathValue("id"))
		return err
	}); err != nil {
		return nil, err
	}
	if q.Approver.Subject != c.p.Subject {
		return nil, fail(http.StatusNotFound, "not_found", "there is no such request")
	}
	out := map[string]any{"request": q.ID, "state": q.State, "expiresAt": q.Expires}
	if q.State == approvalGiven {
		out["approval"], out["claims"] = q.Approval, q.Claims
	}
	return ok(out)
}

//go:embed surface
var surfaceFiles embed.FS

var surfacePage = template.Must(template.New("page.html").Funcs(template.FuncMap{"visible": visible}).ParseFS(surfaceFiles, "surface/page.html"))

// visible writes out what does not show: control characters and marks that
// change the direction of the text would let two different operations look
// the same.
func visible(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == ' ' || unicode.IsGraphic(r) && !unicode.Is(unicode.Zs, r) && !unicode.Is(unicode.Mn, r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, "\\u{%X}", r)
		}
	}
	return b.String()
}

type surfaceView struct {
	Org, State string
	Q          *approvalRequest
	Major      string
	Params     string
	Options    string
}

// SurfaceHandler serves the approval page. It belongs on a listener and an
// origin of its own; nothing else is served there.
func (s *Server) SurfaceHandler() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, status int, v surfaceView) {
		var b bytes.Buffer
		if err := surfacePage.Execute(&b, v); err != nil {
			s.Log.Error("the approval page cannot be written", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		w.Write(b.Bytes())
	}
	for name, kind := range map[string]string{"approve.js": "text/javascript", "approve.css": "text/css"} {
		raw, err := surfaceFiles.ReadFile("surface/" + name)
		if err != nil {
			panic(err)
		}
		mux.HandleFunc("GET /"+name, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kind+"; charset=utf-8")
			w.Write(raw)
		})
	}
	mux.HandleFunc("GET /a/{tenant}/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.surfaceView(r)
		if err != nil {
			e := mapError(err)
			if e.Status >= 500 {
				s.Log.Error("approval page", "error", err)
			}
			page(w, e.Status, surfaceView{State: "unknown"})
			return
		}
		page(w, http.StatusOK, *v)
	})
	decide := func(fn func(*http.Request, []byte) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := grant.NewID()
			if r.Header.Get("Origin") != s.Config.ApprovalOrigin || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				s.writeError(w, id, fail(http.StatusForbidden, "wrong_origin", "decide on the approval page"))
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			if err == nil {
				err = fn(r, body)
			}
			if err != nil {
				s.writeError(w, id, mapError(err))
				return
			}
			writeJSON(w, http.StatusOK, nil, map[string]any{"done": true})
		}
	}
	mux.HandleFunc("POST /a/{tenant}/{id}/approve", decide(s.surfaceApprove))
	mux.HandleFunc("POST /a/{tenant}/{id}/refuse", decide(func(r *http.Request, _ []byte) error { return s.surfaceRefuse(r) }))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("Permissions-Policy", "publickey-credentials-get=(self)")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// surfaceTx runs fn for the request a page address names.
func (s *Server) surfaceTx(r *http.Request, fn func(store.Tx, *approvalRequest, int64) error) error {
	tenant := r.PathValue("tenant")
	if !s.hasSurface() || !nameRe.MatchString(tenant) {
		return fail(http.StatusNotFound, "not_found", "there is no such request")
	}
	return s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		q, ver, err := s.loadApproval(tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		return fn(tx, q, ver)
	})
}

func (s *Server) surfaceAssertion(tx store.Tx, q *approvalRequest) (*webauthn.WebAuthn, *passkeyUser, *protocol.CredentialAssertion, *webauthn.SessionData, map[string]int64, error) {
	rp, err := s.surfaceParty()
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	user, versions, err := loadPasskeyUser(tx, tx.Tenant(), q.Approver.Subject)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	if len(user.creds) == 0 {
		return nil, nil, nil, nil, nil, fail(http.StatusConflict, "passkey_none", "the approver has no key")
	}
	challenge, err := q.challenge(tx.Tenant(), s.Config.ApprovalOrigin)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	options, session, err := rp.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired), webauthn.WithChallenge(challenge))
	return rp, user, options, session, versions, err
}

func (s *Server) surfaceView(r *http.Request) (*surfaceView, error) {
	var v *surfaceView
	err := s.surfaceTx(r, func(tx store.Tx, q *approvalRequest, _ int64) error {
		v = &surfaceView{Org: tx.Tenant(), State: q.State, Q: q, Major: fmt.Sprintf("%d.%02d", q.Body.Amount/100, q.Body.Amount%100)}
		if len(q.Body.Params) > 0 {
			var b bytes.Buffer
			if err := json.Indent(&b, q.Body.Params, "", "  "); err != nil {
				return err
			}
			v.Params = b.String()
		}
		if q.State != approvalOpen {
			return nil
		}
		_, _, options, _, _, err := s.surfaceAssertion(tx, q)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(options)
		v.Options = string(raw)
		return err
	})
	return v, err
}

// surfaceEvent is the trail of a decision made on the page.
func surfaceEvent(q *approvalRequest, outcome, reason string, more map[string]any) *store.AuditEvent {
	d := map[string]any{"request": q.ID, "surface": "approval-page", "resource": q.Body.Resource.ID, "amount": q.Body.Amount, "requester": q.Body.Requester, "intent": q.Body.Intent, "paramsHash": q.ParamsHash}
	for k, v := range more {
		d[k] = v
	}
	e := &store.AuditEvent{Source: "control", Actor: q.Approver.Subject, Action: "operation.approve", Resource: "operation/" + q.Operation, Outcome: outcome, Reason: reason, TraceID: q.ID}
	e.Detail, _ = json.Marshal(d)
	return e
}

func (s *Server) surfaceRefuse(r *http.Request) error {
	return s.surfaceTx(r, func(tx store.Tx, q *approvalRequest, ver int64) error {
		if q.State != approvalOpen {
			return fail(http.StatusConflict, "already_decided", "this request is %s", q.State)
		}
		q.State = approvalRefused
		if _, err := tx.PutDoc(kindApprovalRequest, q.ID, q, ver); err != nil {
			return err
		}
		return tx.AppendAudit(surfaceEvent(q, "deny", "refused_by_approver", nil))
	})
}

// surfaceApprove checks everything again: between preparing and signing the
// policy, the person's standing and their keys may have changed.
func (s *Server) surfaceApprove(r *http.Request, body []byte) error {
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
	if err != nil {
		return fail(http.StatusBadRequest, "passkey_invalid", "the signature cannot be read")
	}
	var seen approvalRequest
	if err := s.surfaceTx(r, func(_ store.Tx, q *approvalRequest, _ int64) error { seen = *q; return nil }); err != nil {
		return err
	}
	tenant := r.PathValue("tenant")
	if err := s.subjectLive(r.Context(), &seen.Approver, seen.Environment); err != nil {
		return err
	}
	if err := s.consistent(r.Context(), tenant, seen.Environment); err != nil {
		return err
	}
	var refused *apiError
	err = s.surfaceTx(r, func(tx store.Tx, q *approvalRequest, ver int64) error {
		refused = nil
		if q.State != approvalOpen {
			return fail(http.StatusConflict, "already_decided", "this request is %s", q.State)
		}
		deny := func(e *apiError) error {
			refused = e
			return tx.AppendAudit(surfaceEvent(q, "deny", e.Code, nil))
		}
		rp, user, _, session, versions, err := s.surfaceAssertion(tx, q)
		if err != nil {
			return err
		}
		cred, err := rp.ValidateLogin(user, *session, parsed)
		if err != nil {
			return deny(fail(http.StatusForbidden, "passkey_invalid", "the signature is not one for this operation on this page"))
		}
		if cred.Authenticator.CloneWarning {
			return deny(fail(http.StatusForbidden, "passkey_cloned", "the authenticator's counter went backwards"))
		}
		audience, err := s.approvable(tx, &q.Approver, q.Environment, q.Operation, q.Body)
		if e := (*apiError)(nil); errors.As(err, &e) {
			return deny(e)
		} else if err != nil {
			return err
		}
		key := credKey(q.Approver.Subject, cred.ID)
		var known storedPasskey
		if _, err := tx.GetDoc(kindPasskey, key, &known); err != nil {
			return err
		}
		known.Credential, known.LastUsed = *cred, s.now()
		if _, err := tx.PutDoc(kindPasskey, key, known, versions[key]); err != nil {
			return err
		}
		claims := s.approvalClaims(tenant, q.Environment, q.Operation, audience, q.Body, q.ParamsHash, q.Approver.Subject)
		token, err := approval.Issue(claims, s.Keys.Grant.ID, s.Keys.Grant.Signer())
		if err != nil {
			return err
		}
		q.State, q.Approval, q.Claims = approvalGiven, token, &claims
		if _, err := tx.PutDoc(kindApprovalRequest, q.ID, q, ver); err != nil {
			return err
		}
		return tx.AppendAudit(surfaceEvent(q, "ok", "", map[string]any{"approval": claims.ID, "credential": base64.RawURLEncoding.EncodeToString(cred.ID)}))
	})
	if err == nil && refused != nil {
		return refused
	}
	return err
}

// approvable finds the audience of the operation if this person may approve
// it as it is now in force.
func (s *Server) approvable(tx store.Tx, p *authn.Principal, env, op string, b approveBody) (string, error) {
	eng, _, _, err := s.stable(tx, tx.Tenant(), env)
	if err != nil {
		return "", err
	}
	if eng == nil {
		return "", fail(http.StatusConflict, "no_policy", "no policy is released in this environment")
	}
	id := p.Identity(env)
	audience, allowed, found := "", false, false
	for _, o := range eng.Set.Operations {
		if o.Spec.Operation != op || o.Spec.Workload != b.Workload || o.Spec.Resource != b.Resource.Type || o.Spec.Limits.ApprovalAbove == 0 {
			continue
		}
		found = true
		if b.Amount > o.Spec.Limits.MaxAmount {
			return "", fail(http.StatusUnprocessableEntity, "amount_exceeds_limit", "the amount is above what this operation may ever move")
		}
		if id.Has(o.Spec.Limits.Approver) {
			allowed, audience = true, o.Spec.Grant.Audience
		}
	}
	switch {
	case !found:
		return "", fail(http.StatusNotFound, "not_found", "no operation with an approval rule matches")
	case !allowed:
		return "", fail(http.StatusForbidden, "not_an_approver", "your role may not approve this operation")
	}
	return audience, nil
}

// approvalClaims is what an approval says, valid from now.
func (s *Server) approvalClaims(tenant, env, op, audience string, b approveBody, phash, approver string) approval.Claims {
	now := s.now()
	return approval.Claims{ID: grant.NewID(), Issuer: s.Config.Issuer, Audience: audience, Tenant: tenant, Environment: env, Workload: b.Workload, Operation: op,
		Resource: b.Resource.ID, ParamsHash: phash, Amount: b.Amount, Intent: b.Intent, Requester: b.Requester, Approver: approver,
		IssuedAt: now.Unix(), Expires: now.Add(10 * time.Minute).Unix()}
}
