package control

import (
	"context"
	"encoding/json"
	"github.com/brstic/stit/internal/authn"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/approval"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/store"
)

type approveBody struct {
	Environment string `json:"environment"`
	// Workload is the application that will execute the operation.
	Workload string `json:"workload"`
	Resource struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	Params     json.RawMessage `json:"params,omitempty"`
	ParamsHash string          `json:"paramsHash,omitempty"`
	Amount     int64           `json:"amount"`
	Intent     string          `json:"intent"`
	// Requester is the person the operation runs for.
	Requester string `json:"requester"`
}

// approveOperation is the trusted surface for large business effects: the
// approver signs in with a hardware-backed key, proves possession of their
// registered device key, and confirms one operation with its exact object,
// parameters and amount. The result is bound to all of them.
func (s *Server) approveOperation(c *reqCtx) (*response, error) {
	var b approveBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	op := c.r.PathValue("name")
	if b.Workload == "" || b.Resource.ID == "" || b.Intent == "" || b.Requester == "" || b.Amount <= 0 {
		return nil, fail(http.StatusBadRequest, "body_malformed", "workload, resource, intent, requester and a positive amount are required")
	}
	if !c.p.StrongAuth() {
		return nil, fail(http.StatusForbidden, "strong_authentication_required", "approving requires a passkey or hardware key sign-in")
	}
	if !c.p.Fresh(s.now(), s.Config.PrivilegedFreshness) {
		return nil, fail(http.StatusForbidden, "fresh_authentication_required", "sign in again to approve")
	}
	if b.Requester == c.p.Subject {
		s.tx(c, func(tx store.Tx) error {
			return tx.AppendAudit(c.audit("operation.approve", "operation/"+op, "deny", "self_approval", map[string]any{"resource": b.Resource.ID, "amount": b.Amount}))
		})
		return nil, fail(http.StatusForbidden, "self_approval", "the requester cannot approve their own operation")
	}
	if _, err := s.checkProof(c.r.Context(), c.r.Header.Get(ProofHeader), authnBearer(c)); err != nil {
		return nil, err
	}
	phash := b.ParamsHash
	if len(b.Params) > 0 {
		cn, err := canon.Canonicalize(b.Params)
		if err != nil {
			return nil, fail(http.StatusBadRequest, "params_malformed", "parameters must be canonicalisable JSON")
		}
		phash = canon.HashBytes(cn)
	}
	var token, refused string
	var claims approval.Claims
	err = s.tx(c, func(tx store.Tx) error {
		refused = ""
		eng, _, _, err := s.stable(tx, c.p.Tenant, env)
		if err != nil {
			return err
		}
		if eng == nil {
			return fail(http.StatusConflict, "no_policy", "no policy is released in this environment")
		}
		id := c.p.Identity(env)
		audience, allowed, found := "", false, false
		for _, o := range eng.Set.Operations {
			if o.Spec.Operation != op || o.Spec.Workload != b.Workload || o.Spec.Resource != b.Resource.Type || o.Spec.Limits.ApprovalAbove == 0 {
				continue
			}
			found = true
			if b.Amount > o.Spec.Limits.MaxAmount {
				return fail(http.StatusUnprocessableEntity, "amount_exceeds_limit", "the amount is above what this operation may ever move")
			}
			if id.Has(o.Spec.Limits.Approver) {
				allowed, audience = true, o.Spec.Grant.Audience
			}
		}
		if !found {
			return fail(http.StatusNotFound, "not_found", "no operation with an approval rule matches")
		}
		if !allowed {
			// Recorded, and the transaction commits: a refused attempt to
			// approve is exactly what the trail is for.
			refused = "not_an_approver"
			return tx.AppendAudit(c.audit("operation.approve", "operation/"+op, "deny", refused, map[string]any{"resource": b.Resource.ID, "amount": b.Amount, "requester": b.Requester}))
		}
		now := s.now()
		claims = approval.Claims{ID: grant.NewID(), Issuer: s.Config.Issuer, Audience: audience, Tenant: c.p.Tenant, Environment: env, Workload: b.Workload, Operation: op,
			Resource: b.Resource.ID, ParamsHash: phash, Amount: b.Amount, Intent: b.Intent, Requester: b.Requester, Approver: c.p.Subject,
			IssuedAt: now.Unix(), Expires: now.Add(10 * time.Minute).Unix()}
		token, err = approval.Issue(claims, s.Keys.Grant.ID, s.Keys.Grant.Signer())
		if err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("operation.approve", "operation/"+op, "ok", "", map[string]any{"approval": claims.ID, "resource": b.Resource.ID, "amount": b.Amount, "requester": b.Requester, "intent": b.Intent, "paramsHash": phash}))
	})
	if err != nil {
		return nil, err
	}
	if refused != "" {
		return nil, fail(http.StatusForbidden, refused, "your role may not approve this operation")
	}
	return created(map[string]any{"approval": token, "claims": claims})
}

// subjectLive refuses a principal whose subject was revoked at or after the
// moment it authenticated. An unknown authentication time counts as old.
func (s *Server) subjectLive(ctx context.Context, p *authn.Principal, env string) error {
	var at int64
	var off bool
	err := s.Store.Tx(ctx, p.Tenant, func(tx store.Tx) error {
		set, err := tx.Revocations(env)
		if err != nil {
			return err
		}
		at = set.Subjects[p.Tenant+"/"+p.Subject]
		off, err = blocked(tx, p.Subject)
		return err
	})
	if err != nil {
		return err
	}
	if off {
		// The identity provider said this person no longer works here; a
		// fresh sign-in does not change that.
		return fail(http.StatusUnauthorized, "subject_deprovisioned", "this account was deprovisioned by the organisation's identity provider")
	}
	if at > 0 && (p.AuthTime.IsZero() || p.AuthTime.Unix() <= at) {
		return fail(http.StatusUnauthorized, "subject_revoked", "access for this account was revoked; sign in again")
	}
	return nil
}
