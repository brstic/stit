package control

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/simulate"
	"github.com/brstic/stit/internal/store"
)

// ConnectTool is the prefix of the tool name that lets a task open a session
// to a private service: "connect:<service>".
const ConnectTool = "connect:"

type delegatedSessionBody struct {
	Service string          `json:"service"`
	Purpose string          `json:"purpose"`
	JWK     json.RawMessage `json:"jwk"`
}

// delegateSession opens a session to a private service for a delegated task.
// The task acts with the intersection of what its owner may do and what the
// task was given: the service must be among its tools, the access rule must
// allow the owner (or name the agent), and every parent must still be alive.
// The grant carries the task as its parent, so ending the task or any of its
// ancestors closes the flows.
func (s *Server) delegateSession(w http.ResponseWriter, r *http.Request) {
	peer, err := s.Peer(r)
	if err != nil || peer.Role != identity.RoleWorkload {
		s.instanceFail(w, fail(http.StatusUnauthorized, "identity_required", "a workload certificate is required"))
		return
	}
	raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var b delegatedSessionBody
	if err := json.Unmarshal(raw, &b); err != nil || b.Service == "" {
		s.instanceFail(w, fail(http.StatusBadRequest, "body_malformed", "service and jwk are required"))
		return
	}
	jkt, _, err := clientKey(b.JWK)
	if err != nil {
		s.instanceFail(w, fail(http.StatusBadRequest, "key_required", "the task's key (jwk) is required"))
		return
	}
	ctx, id, env, tenant := r.Context(), r.PathValue("id"), peer.Environment, peer.Tenant
	if err := s.consistent(ctx, tenant, env); err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	pjkt, err := s.checkProof(ctx, r.Header.Get(ProofHeader), id)
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	if pjkt != jkt {
		s.instanceFail(w, fail(http.StatusForbidden, "proof_key_mismatch", "the grant must be bound to the key of the task"))
		return
	}
	var (
		dlg     Delegation
		d       decision.Decision
		apiErr  *apiError
		sess    Session
		compact string
		req     decision.AccessRequest
	)
	err = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		apiErr = nil
		chain, err := delegationChain(tx, env, id)
		if err != nil {
			apiErr = fail(http.StatusForbidden, "delegation_invalid", "the task is unknown")
			return nil
		}
		dlg = chain[0]
		now := s.now()
		if dlg.Key != jkt {
			apiErr = fail(http.StatusForbidden, "proof_key_mismatch", "the task belongs to another key")
			return nil
		}
		for _, x := range chain {
			if x.RevokedAt != nil || !now.Before(x.ExpiresAt) {
				apiErr = fail(http.StatusForbidden, "delegation_ended", "the task or one of its parents has ended")
				return nil
			}
		}
		if !contains(dlg.Tools, ConnectTool+b.Service) {
			apiErr = fail(http.StatusForbidden, "tool_not_delegated", "this task may not connect to %s", b.Service)
			return nil
		}
		// The task's own budget first: an exhausted task does not get to
		// spend the shared budgets of the rule.
		for _, x := range chain {
			if x.Spent+1 > x.Budget {
				apiErr = fail(http.StatusTooManyRequests, "delegation_budget_exhausted", "the budget of task %s is used up", x.ID)
				return nil
			}
		}
		eng, _, rev, err := s.stable(tx, tenant, env)
		if err != nil {
			return err
		}
		if eng == nil {
			apiErr = fail(http.StatusForbidden, decision.ReasonNoPolicy, "no policy is released")
			return nil
		}
		var frozen map[string]any
		if _, err := tx.GetDoc(kindFrozen, envID(env, b.Service), &frozen); err == nil {
			apiErr = fail(http.StatusForbidden, "service_frozen", "the service is frozen")
			return nil
		}
		// The owner authenticated when the task was created; the task's key
		// stands in for the device.
		ident := decision.Identity{Verified: true, Tenant: tenant, Environment: env, Subject: dlg.Owner, Groups: dlg.Groups, Roles: dlg.Roles, Agent: dlg.Agent,
			Workload: peer.Name, Device: decision.Device{ID: jkt, Verified: true}, AuthTime: dlg.CreatedAt, Risk: "low"}
		req = decision.AccessRequest{Identity: ident, Service: b.Service, Purpose: b.Purpose}
		d = eng.AuthorizeAccess(ctx, req)
		if !d.Allow {
			return nil
		}
		for _, x := range chain {
			var cur Delegation
			ver, err := tx.GetDoc(kindDelegation, envID(env, x.ID), &cur)
			if err != nil {
				return err
			}
			cur.Spent++
			if _, err := tx.PutDoc(kindDelegation, envID(env, x.ID), cur, ver); err != nil {
				return err
			}
		}
		svc := eng.Set.Services[b.Service]
		ttl := d.Grant.TTL
		if left := dlg.ExpiresAt.Sub(now); left < ttl {
			ttl = left // a session cannot outlive its task
		}
		sess = Session{ID: "ses-" + grant.NewID(), Environment: env, Subject: dlg.Owner, Service: b.Service, Site: svc.Spec.Site, Purpose: "task " + dlg.ID + ": " + b.Purpose,
			Policy: d.Policy, Device: jkt, Critical: d.Grant.Critical, StartedAt: now, ExpiresAt: now.Add(ttl)}
		var claims *grant.Claims
		compact, claims, err = s.issuer().Issue(grant.Claims{
			Audience: d.Grant.Audience, Tenant: tenant, Environment: env, Subject: dlg.Owner, Service: b.Service, Operation: "connect",
			PolicyRevision: rev.Number, Confirm: grant.Confirm{JKT: jkt}, MaxUses: d.Grant.MaxUses, Session: sess.ID, Parent: dlg.ID, Critical: d.Grant.Critical, Policy: d.Policy,
		}, ttl)
		if err != nil {
			return err
		}
		sess.Grant = claims.ID
		if _, err := tx.PutDoc(kindSession, envID(env, sess.ID), sess, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "agent:" + dlg.Agent, Action: "decision.access", Resource: "service/" + b.Service, Outcome: "ok",
			Detail: mustJSON(map[string]any{"sample": simulate.Sample{Access: &req}, "trace": d.Trace, "policy": d.Policy, "session": sess.ID, "delegation": dlg.ID, "owner": dlg.Owner})})
	})
	switch {
	case err != nil:
		s.instanceFail(w, mapError(err))
		return
	case apiErr != nil:
		s.instanceFail(w, apiErr)
		return
	case !d.Allow:
		s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "agent:" + dlg.Agent, Action: "decision.access", Resource: "service/" + b.Service, Outcome: "deny", Reason: d.Reason,
				Detail: mustJSON(map[string]any{"sample": simulate.Sample{Access: &req}, "trace": d.Trace, "delegation": dlg.ID})})
		})
		s.instanceFail(w, denied(d))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{"session": sess, "grant": compact, "audience": d.Grant.Audience, "expiresAt": sess.ExpiresAt, "relays": s.Config.Relays})
}
