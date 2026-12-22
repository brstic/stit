package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/simulate"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/strictjson"
)

// ProofAudience is the audience of proofs presented to the control plane.
const ProofAudience = "stit-control"

// ProofHeader carries the proof of possession of a client key.
const ProofHeader = "Stit-Proof"

// checkProof verifies a proof of possession bound to the caller's bearer
// token and returns the thumbprint of the key that made it. Each proof is
// accepted once.
func (s *Server) checkProof(ctx context.Context, proof, boundTo string) (string, error) {
	bad := func(code string) error {
		return fail(http.StatusUnauthorized, code, "a fresh proof of possession of the client key is required")
	}
	if proof == "" {
		return "", bad("proof_missing")
	}
	tok, err := jose.Parse(proof, grant.TypProof)
	if err != nil || tok.Header.JWK == nil || tok.Header.Kid != "" {
		return "", bad("proof_invalid")
	}
	key, err := tok.Header.JWK.Key()
	if err != nil || tok.Verify(key) != nil {
		return "", bad("proof_invalid")
	}
	var pc grant.ProofClaims
	if err := strictjson.Unmarshal(tok.Payload, &pc); err != nil || pc.ID == "" {
		return "", bad("proof_invalid")
	}
	if pc.GrantHash != jose.Hash(boundTo) || pc.Audience != ProofAudience {
		return "", bad("proof_invalid")
	}
	now := s.now()
	iat := time.Unix(pc.IssuedAt, 0)
	if now.Sub(iat) > 30*time.Second || iat.Sub(now) > 5*time.Second {
		return "", bad("proof_stale")
	}
	if _, fresh, err := s.Store.Consume(ctx, "pop:"+ProofAudience+":"+pc.ID, 1, now.Add(time.Minute)); err != nil {
		return "", fail(http.StatusServiceUnavailable, "replay_store_unavailable", "the proof could not be checked")
	} else if !fresh {
		return "", bad("proof_replayed")
	}
	return jose.Thumbprint(key), nil
}

// ---- devices ---------------------------------------------------------------

// registerDevice binds a client key to the signed-in user. It requires a
// passkey sign-in that just happened and a proof that the caller holds the
// key being registered.
func (s *Server) registerDevice(c *reqCtx) (*response, error) {
	if !c.p.StrongAuth() {
		return nil, fail(http.StatusForbidden, "strong_authentication_required", "registering a device requires a passkey or hardware key sign-in")
	}
	if !c.p.Fresh(s.now(), 5*time.Minute) {
		return nil, fail(http.StatusForbidden, "fresh_authentication_required", "sign in again to register a device")
	}
	var b struct {
		Name string `json:"name"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	jkt, err := s.checkProof(c.r.Context(), c.r.Header.Get(ProofHeader), authn.Bearer(c.r))
	if err != nil {
		return nil, err
	}
	d := Device{ID: jkt, Subject: c.p.Subject, Name: b.Name, CreatedAt: s.now()}
	err = s.tx(c, func(tx store.Tx) error {
		if _, err := tx.PutDoc(kindDevice, c.p.Subject+"/"+jkt, d, store.AnyVersion); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("device.register", "device/"+jkt, "ok", "", map[string]any{"name": b.Name}))
	})
	if err != nil {
		return nil, err
	}
	return created(d)
}

func devicesOf(tx store.Tx, subject string) ([]Device, error) {
	docs, err := tx.ListDocs(kindDevice, "", 1000)
	if err != nil {
		return nil, err
	}
	out := []Device{}
	for _, d := range docs {
		if strings.HasPrefix(d.ID, subject+"/") {
			var dev Device
			if json.Unmarshal(d.Body, &dev) == nil && dev.Subject == subject {
				out = append(out, dev)
			}
		}
	}
	return out, nil
}

func (s *Server) listDevices(c *reqCtx) (*response, error) {
	var out []Device
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		out, err = devicesOf(tx, c.p.Subject)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"devices": out})
}

func (s *Server) removeDevice(c *reqCtx) (*response, error) {
	id := c.r.PathValue("id")
	err := s.tx(c, func(tx store.Tx) error {
		if err := tx.DeleteDoc(kindDevice, c.p.Subject+"/"+id); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("device.remove", "device/"+id, "ok", "", nil))
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"removed": id})
}

// ---- sessions --------------------------------------------------------------

type sessionBody struct {
	Environment string `json:"environment"`
	Service     string `json:"service"`
	Purpose     string `json:"purpose"`
}

func denied(d decision.Decision) *apiError {
	status := http.StatusForbidden
	if d.Reason == decision.ReasonBudget {
		status = http.StatusTooManyRequests
	}
	if d.Reason == decision.ReasonDependency {
		status = http.StatusServiceUnavailable
	}
	e := fail(status, d.Reason, "the request was denied at the %s stage", d.Stage)
	e.Retry = d.RetryAfter
	e.Extra = map[string]any{"stage": d.Stage, "revision": d.Revision}
	return e
}

// openSession decides on access to a private service and, on allow, issues a
// short grant bound to the caller's device key. The service itself is never
// addressed by the client: the grant names it, the connector's signed policy
// says where it is.
func (s *Server) openSession(c *reqCtx) (*response, error) {
	var b sessionBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	// The key the grant will be bound to must be in the caller's hands now.
	jkt, err := s.checkProof(c.r.Context(), c.r.Header.Get(ProofHeader), authn.Bearer(c.r))
	if err != nil {
		return nil, err
	}
	id := c.p.Identity(env)
	var (
		eng    *decision.Engine
		rev    *store.Revision
		frozen bool
	)
	err = s.tx(c, func(tx store.Tx) error {
		devs, err := devicesOf(tx, c.p.Subject)
		if err != nil {
			return err
		}
		for _, d := range devs {
			if d.ID == jkt {
				id.Device = decision.Device{ID: jkt, Verified: true}
			}
		}
		var f map[string]any
		if _, err := tx.GetDoc(kindFrozen, envID(env, b.Service), &f); err == nil {
			frozen = true
		}
		eng, _, rev, err = s.stable(tx, c.p.Tenant, env)
		return err
	})
	if err != nil {
		return nil, err
	}
	req := decision.AccessRequest{Identity: id, Service: b.Service, Purpose: b.Purpose}
	var d decision.Decision
	switch {
	case eng == nil:
		d = s.emptyEngine(c.p.Tenant, env).EvaluateAccess(req)
	case frozen:
		d = eng.EvaluateAccess(req)
		if d.Allow {
			d.Allow, d.Reason, d.Stage = false, "service_frozen", decision.StageMandatory
		}
	default:
		d = eng.AuthorizeAccess(c.r.Context(), req)
	}
	sample := simulate.Sample{Access: &req}
	if !d.Allow {
		s.tx(c, func(tx store.Tx) error {
			return tx.AppendAudit(c.audit("decision.access", "service/"+b.Service, "deny", d.Reason, map[string]any{"sample": sample, "trace": d.Trace, "policy": d.Policy, "revision": d.Revision}))
		})
		return nil, denied(d)
	}
	svc := eng.Set.Services[b.Service]
	sess := Session{
		ID: "ses-" + grant.NewID(), Environment: env, Subject: c.p.Subject, Service: b.Service, Site: svc.Spec.Site, Purpose: b.Purpose,
		Policy: d.Policy, Device: jkt, Critical: d.Grant.Critical, StartedAt: s.now(), ExpiresAt: s.now().Add(d.Grant.TTL),
	}
	compact, claims, err := s.issuer().Issue(grant.Claims{
		Audience: d.Grant.Audience, Tenant: c.p.Tenant, Environment: env, Subject: c.p.Subject, Service: b.Service, Operation: "connect",
		PolicyRevision: rev.Number, Confirm: grant.Confirm{JKT: jkt}, MaxUses: d.Grant.MaxUses, Session: sess.ID, Critical: d.Grant.Critical, Policy: d.Policy,
	}, d.Grant.TTL)
	if err != nil {
		return nil, err
	}
	sess.Grant = claims.ID
	// The record and the grant go together: if the trail cannot be written,
	// the grant is not handed out.
	err = s.tx(c, func(tx store.Tx) error {
		if _, err := tx.PutDoc(kindSession, envID(env, sess.ID), sess, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("decision.access", "service/"+b.Service, "ok", "", map[string]any{"sample": sample, "trace": d.Trace, "policy": d.Policy, "revision": d.Revision, "session": sess.ID, "grant": claims.ID}))
	})
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "audit_unavailable", "the decision could not be recorded, so no grant was issued")
	}
	return created(map[string]any{"session": sess, "grant": compact, "audience": d.Grant.Audience, "expiresAt": sess.ExpiresAt, "relays": s.Config.Relays, "decision": d})
}

func (s *Server) listSessions(c *reqCtx) (*response, error) {
	var all []Session
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		all, err = listEnv[Session](tx, kindSession, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	admin := c.need(authn.RoleOperator, authn.RoleAuditor, authn.RoleSecurityReviewer) == nil
	now := s.now()
	out := []map[string]any{}
	sort.Slice(all, func(i, j int) bool { return all[i].StartedAt.After(all[j].StartedAt) })
	for _, x := range all {
		if !admin && x.Subject != c.p.Subject {
			continue
		}
		if st := c.r.URL.Query().Get("state"); st != "" && st != x.State(now) {
			continue
		}
		raw, _ := json.Marshal(x)
		var m map[string]any
		json.Unmarshal(raw, &m)
		m["state"] = x.State(now)
		out = append(out, m)
		if len(out) >= 500 {
			break
		}
	}
	return ok(map[string]any{"environment": c.env, "sessions": out})
}

// revoke appends to the revocation list and wakes every waiting instance.
func (s *Server) revoke(tx store.Tx, env string, delta revocation.Set) (int64, error) {
	set, err := tx.AppendRevocation(env, delta)
	return set.Epoch, err
}

type revokeBody struct {
	Reason   string `json:"reason"`
	Incident string `json:"incident"`
}

// revokeSession ends a session. The operator may end any session; a user may
// end their own.
func (s *Server) revokeSession(c *reqCtx) (*response, error) {
	var b revokeBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	var sess Session
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		ver, err := tx.GetDoc(kindSession, envID(c.env, c.r.PathValue("id")), &sess)
		if err != nil {
			return err
		}
		if sess.Subject != c.p.Subject && c.need(authn.RoleOperator) != nil {
			// Somebody else's session looks like no session at all.
			return errNotFound
		}
		if sess.RevokedAt == nil {
			now := s.now()
			sess.RevokedAt, sess.RevokedBy, sess.Reason, sess.Incident = &now, c.p.Subject, b.Reason, b.Incident
			if _, err := tx.PutDoc(kindSession, envID(c.env, sess.ID), sess, ver); err != nil {
				return err
			}
		}
		if epoch, err = s.revoke(tx, c.env, revocation.Set{Sessions: []string{sess.ID}}); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("session.revoke", "session/"+sess.ID, "ok", b.Reason, map[string]any{"incident": b.Incident, "epoch": epoch, "service": sess.Service, "subject": sess.Subject}))
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"session": sess.ID, "epoch": epoch, "confirmations": "/v1/revocations?epoch=" + itoa(epoch)})
}

// revokeSubject cuts off everything issued to a subject up to now.
func (s *Server) revokeSubject(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b revokeBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	subject := c.r.PathValue("subject")
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if epoch, err = s.revoke(tx, c.env, revocation.Set{Subjects: map[string]int64{c.p.Tenant + "/" + subject: s.now().Unix()}}); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("subject.revoke", "subject/"+subject, "ok", b.Reason, map[string]any{"incident": b.Incident, "epoch": epoch}))
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"subject": subject, "epoch": epoch, "confirmations": "/v1/revocations?epoch=" + itoa(epoch)})
}

var keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// revokeKey voids every grant a key signed and cuts the flows under them, for
// this organisation and environment. It is what follows the suspicion that a
// grant key leaked. The key that signs now is refused without inUse: with it
// revoked no new grant is accepted until another key signs.
func (s *Server) revokeKey(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b struct {
		revokeBody
		InUse bool `json:"inUse"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	kid := c.r.PathValue("kid")
	if !keyIDRe.MatchString(kid) {
		return nil, fail(http.StatusBadRequest, "invalid_key_id", "not a key id")
	}
	for _, k := range []*keys.Key{s.Keys.Lease, s.Keys.Revocation, s.Keys.Bundle, s.Keys.Audit} {
		if k != nil && k.ID == kid {
			return nil, fail(http.StatusBadRequest, "not_a_grant_key", "only grant keys are revoked this way; replace a %s key in the trust file", k.Purpose)
		}
	}
	current := s.Keys.Grant.ID == kid
	if current && !b.InUse {
		return nil, fail(http.StatusConflict, "key_in_use", "this key signs the grants now; let another one sign first, or confirm with inUse that nobody gets a new session until then")
	}
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if epoch, err = s.revoke(tx, c.env, revocation.Set{Keys: []string{kid}}); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("key.revoke", "key/"+kid, "ok", b.Reason, map[string]any{"incident": b.Incident, "epoch": epoch, "inUse": current}))
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"key": kid, "epoch": epoch, "confirmations": "/v1/revocations?epoch=" + itoa(epoch)})
}

// revokeWorkload voids every certificate a workload holds: brokers, the
// egress proxy, the gateway and the control plane refuse it until it presents
// one issued later.
func (s *Server) revokeWorkload(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b revokeBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	name := c.r.PathValue("name")
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil {
			return err
		}
		if res == nil || res.Set.Workloads[name] == nil {
			return errNotFound
		}
		if epoch, err = s.revoke(tx, c.env, revocation.Set{Workloads: map[string]int64{name: s.now().Unix()}}); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("workload.revoke", "workload/"+name, "ok", b.Reason, map[string]any{"incident": b.Incident, "epoch": epoch}))
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"workload": name, "epoch": epoch, "confirmations": "/v1/revocations?epoch=" + itoa(epoch)})
}

// revocationStatus shows which instances have confirmed an epoch: a
// revocation is done when every enforcement point holds it, not when it was
// requested.
func (s *Server) revocationStatus(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var insts []Instance
	var set revocation.Set
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if insts, err = listEnv[Instance](tx, kindInstance, c.env); err != nil {
			return err
		}
		set, err = tx.Revocations(c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	epoch := set.Epoch
	if q := atoi64(c.r.URL.Query().Get("epoch")); q > 0 {
		epoch = q
	}
	confirmed, pending := []string{}, []string{}
	for _, i := range insts {
		if i.RevocationEpoch >= epoch {
			confirmed = append(confirmed, i.Name)
		} else {
			pending = append(pending, i.Name)
		}
	}
	sort.Strings(confirmed)
	sort.Strings(pending)
	return ok(map[string]any{"environment": c.env, "epoch": epoch, "current": set.Epoch, "confirmed": confirmed, "pending": pending, "complete": len(pending) == 0, "grantKey": s.Keys.Grant.ID,
		"revoked": map[string]int{"sessions": len(set.Sessions), "grants": len(set.Grants), "keys": len(set.Keys), "subjects": len(set.Subjects)}})
}

// breakGlass is the emergency path: a named person with the break-glass
// role, a registered device and a sign-in that just happened gets time
// limited access to one named service without a matching access rule. It
// cannot be used quietly: the record is written first and a notification
// leaves through an independent channel. Prohibitions still apply.
func (s *Server) breakGlass(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleBreakGlass); err != nil {
		return nil, err
	}
	if !c.p.StrongAuth() || !c.p.Fresh(s.now(), 5*time.Minute) {
		return nil, fail(http.StatusForbidden, "fresh_authentication_required", "emergency access requires a passkey sign-in within the last five minutes")
	}
	var b struct {
		Environment string `json:"environment"`
		Service     string `json:"service"`
		Reason      string `json:"reason"`
		Incident    string `json:"incident"`
		Minutes     int    `json:"minutes"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(b.Reason)) < 10 {
		return nil, fail(http.StatusBadRequest, "reason_required", "state why emergency access is needed")
	}
	if b.Minutes <= 0 || b.Minutes > 30 {
		b.Minutes = 30
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	jkt, err := s.checkProof(c.r.Context(), c.r.Header.Get(ProofHeader), authn.Bearer(c.r))
	if err != nil {
		return nil, err
	}
	ttl := time.Duration(b.Minutes) * time.Minute
	var sess Session
	var compact string
	err = s.tx(c, func(tx store.Tx) error {
		devs, err := devicesOf(tx, c.p.Subject)
		if err != nil {
			return err
		}
		known := false
		for _, d := range devs {
			known = known || d.ID == jkt
		}
		if !known {
			return fail(http.StatusForbidden, decision.ReasonDevice, "emergency access requires a registered device")
		}
		eng, _, rev, err := s.stable(tx, c.p.Tenant, env)
		if err != nil {
			return err
		}
		if eng == nil {
			return errNotFound
		}
		svc, okSvc := eng.Set.Services[b.Service]
		if !okSvc || svc.Spec.Exposure != "private" {
			return errNotFound
		}
		id := c.p.Identity(env)
		if deny := eng.Set.FirstDeny(policy.DenyQuery{Principals: id.Principals(), Service: b.Service, Operation: "connect"}); deny != nil {
			return fail(http.StatusForbidden, decision.ReasonMandatoryDeny, "%s", deny.Spec.Reason)
		}
		sess = Session{ID: "ses-" + grant.NewID(), Environment: env, Subject: c.p.Subject, Service: b.Service, Site: svc.Spec.Site, Purpose: "break-glass: " + b.Reason,
			Policy: "break-glass", Device: jkt, Critical: svc.Spec.Critical, BreakGlass: true, StartedAt: s.now(), ExpiresAt: s.now().Add(ttl), Incident: b.Incident}
		var claims *grant.Claims
		compact, claims, err = s.issuer().Issue(grant.Claims{
			Audience: "connector:" + svc.Spec.Site, Tenant: c.p.Tenant, Environment: env, Subject: c.p.Subject, Service: b.Service, Operation: "connect",
			PolicyRevision: rev.Number, Confirm: grant.Confirm{JKT: jkt}, MaxUses: 16, Session: sess.ID, Critical: svc.Spec.Critical, Policy: "break-glass",
		}, ttl)
		if err != nil {
			return err
		}
		sess.Grant = claims.ID
		if _, err := tx.PutDoc(kindSession, envID(env, sess.ID), sess, store.MustCreate); err != nil {
			return err
		}
		detail := map[string]any{"service": b.Service, "reason": b.Reason, "incident": b.Incident, "minutes": b.Minutes, "session": sess.ID, "subject": c.p.Subject}
		if err := tx.AppendAudit(c.audit("breakglass.open", "service/"+b.Service, "ok", b.Reason, detail)); err != nil {
			return err
		}
		// Delivered by the outbox to a channel the caller does not control.
		return tx.Enqueue("breakglass", detail)
	})
	if err != nil {
		return nil, err
	}
	return created(map[string]any{"session": sess, "grant": compact, "audience": "connector:" + sess.Site, "expiresAt": sess.ExpiresAt, "relays": s.Config.Relays})
}

func itoa(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// clientKey decodes a JWK into a thumbprint.
func clientKey(raw json.RawMessage) (string, ed25519.PublicKey, error) {
	var j jose.JWK
	if err := strictjson.Unmarshal(raw, &j); err != nil {
		return "", nil, errors.New("invalid jwk")
	}
	k, err := j.Key()
	if err != nil {
		return "", nil, err
	}
	return j.Thumbprint(), k, nil
}
