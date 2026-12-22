package control

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/simulate"
	"github.com/brstic/stit/internal/store"
)

// AuthorizeRequest asks for a grant for one named operation on one object.
type AuthorizeRequest struct {
	// SubjectToken is the verified end user's token as the workload received
	// it. Not used for delegated tasks.
	SubjectToken string `json:"subjectToken,omitempty"`
	// Delegation is the id of the task an AI agent acts under.
	Delegation string `json:"delegation,omitempty"`
	Resource   struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	// Intent identifies the business effect; the same intent never produces
	// two effects.
	Intent string `json:"intent,omitempty"`
	// Params are the exact parameters of the operation. The grant is bound to
	// their canonical hash, so changing any of them afterwards voids it.
	Params     json.RawMessage `json:"params,omitempty"`
	ParamsHash string          `json:"paramsHash,omitempty"`
	Amount     int64           `json:"amount,omitempty"`
	// JWK is the workload's key the grant is bound to.
	JWK json.RawMessage `json:"jwk"`
}

// AuthorizeResponse carries the grant.
type AuthorizeResponse struct {
	Grant     string          `json:"grant"`
	Audience  string          `json:"audience"`
	ExpiresAt int64           `json:"expiresAt"`
	Policy    string          `json:"policy"`
	Revision  int64           `json:"revision"`
	Trace     []decision.Step `json:"trace"`
	Limits    *grant.Limits   `json:"limits,omitempty"`
}

func (s *Server) instanceFail(w http.ResponseWriter, e *apiError) {
	s.writeError(w, grant.NewID(), e)
}

// workloadPeer is the workload that calls, unless its certificate is void.
func (s *Server) workloadPeer(w http.ResponseWriter, r *http.Request) (identity.ID, bool) {
	peer, err := s.Peer(r)
	if err != nil || peer.Role != identity.RoleWorkload {
		s.instanceFail(w, fail(http.StatusUnauthorized, "identity_required", "a workload certificate is required"))
		return peer, false
	}
	var set revocation.Set
	if err := s.Store.Tx(r.Context(), peer.Tenant, func(tx store.Tx) error {
		var err error
		set, err = tx.Revocations(peer.Environment)
		return err
	}); err != nil {
		s.instanceFail(w, mapError(err))
		return peer, false
	}
	if t, ok := set.Workloads[peer.Name]; ok && identity.IssuedAt(r.TLS) <= t {
		s.instanceFail(w, fail(http.StatusForbidden, "workload_revoked", "the certificate of %s was revoked; it needs a new one", peer.Name))
		return peer, false
	}
	return peer, true
}

// authorizeOperation is called by a workload (identified by its certificate)
// on behalf of a user it is serving. The issuer decides everything that can
// be decided without the object; the broker that receives the grant decides
// on the object itself.
func (s *Server) authorizeOperation(w http.ResponseWriter, r *http.Request) {
	peer, ok := s.workloadPeer(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		s.instanceFail(w, fail(http.StatusRequestEntityTooLarge, "body_too_large", "the request body is too large"))
		return
	}
	var req AuthorizeRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		s.instanceFail(w, fail(http.StatusBadRequest, "body_malformed", "the body is not valid JSON"))
		return
	}
	op := r.PathValue("name")
	tenant, env, workload := peer.Tenant, peer.Environment, peer.Name
	ctx := r.Context()
	if err := s.consistent(ctx, tenant, env); err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	jkt, _, err := clientKey(req.JWK)
	if err != nil {
		s.instanceFail(w, fail(http.StatusBadRequest, "key_required", "a client key (jwk) is required to bind the grant"))
		return
	}
	phash := req.ParamsHash
	if len(req.Params) > 0 {
		c, err := canon.Canonicalize(req.Params)
		if err != nil {
			s.instanceFail(w, fail(http.StatusBadRequest, "params_malformed", "parameters must be canonicalisable JSON: %v", err))
			return
		}
		phash = canon.HashBytes(c)
	}

	id := decision.Identity{Workload: workload}
	var dlg *Delegation
	if req.Delegation != "" {
		// A delegated task authenticates with its own key.
		pjkt, err := s.checkProof(ctx, r.Header.Get(ProofHeader), req.Delegation)
		if err != nil {
			s.instanceFail(w, mapError(err))
			return
		}
		if pjkt != jkt {
			s.instanceFail(w, fail(http.StatusForbidden, "proof_key_mismatch", "the grant must be bound to the key of the task"))
			return
		}
	} else {
		p, err := s.Auth.Verify(ctx, req.SubjectToken)
		if err == nil && p.Tenant == tenant {
			err = s.subjectLive(ctx, p, env)
		}
		if err != nil || p.Tenant != tenant {
			// A token of another organisation is as good as no token. The
			// attempt is recorded: a workload asking on behalf of nobody is
			// what a taken-over process looks like.
			s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
				return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "workload:" + workload, Action: "decision.operation", Resource: "operation/" + op, Outcome: "deny", Reason: decision.ReasonUnverified,
					Detail: mustJSON(map[string]any{"workload": workload, "resourceType": req.Resource.Type})})
			})
			s.instanceFail(w, fail(http.StatusForbidden, decision.ReasonUnverified, "the subject token was not accepted"))
			return
		}
		id = p.Identity(env)
		id.Workload = workload
	}

	var (
		d      decision.Decision
		rev    *store.Revision
		apiErr *apiError
		cost   int64 = 1
	)
	opReq := decision.OperationRequest{Workload: workload, Operation: op, Resource: decision.Resource{Type: req.Resource.Type, ID: req.Resource.ID}, Amount: req.Amount}
	err = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		apiErr = nil
		eng, _, rv, err := s.stable(tx, tenant, env)
		if err != nil {
			return err
		}
		rev = rv
		if eng == nil {
			eng = s.emptyEngine(tenant, env)
			rev = &store.Revision{}
		}
		if req.Delegation != "" {
			chain, err := delegationChain(tx, env, req.Delegation)
			if err != nil {
				apiErr = fail(http.StatusForbidden, "delegation_invalid", "the task is unknown")
				return nil
			}
			dlg = &chain[0]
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
			if !contains(dlg.Tools, op) {
				apiErr = fail(http.StatusForbidden, "tool_not_delegated", "this task may not call %s", op)
				return nil
			}
			id = decision.Identity{Verified: true, Tenant: tenant, Environment: env, Subject: dlg.Owner, Groups: dlg.Groups, Roles: dlg.Roles, Agent: dlg.Agent, Workload: workload}
			opReq.Identity = id
			d = eng.PreauthorizeOperation(opReq)
			if !d.Allow {
				return nil
			}
			for _, o := range eng.Set.Operations {
				if o.Metadata.Name == d.Policy && o.Spec.Budgets.Cost > 1 {
					cost = int64(o.Spec.Budgets.Cost)
				}
			}
			// The spend is charged to the task and to every parent: a child
			// consumes its parent's budget, it does not get a new one.
			for _, x := range chain {
				if x.Spent+cost > x.Budget {
					apiErr = fail(http.StatusTooManyRequests, "delegation_budget_exhausted", "the budget of task %s is used up", x.ID)
					return nil
				}
			}
			for _, x := range chain {
				var cur Delegation
				ver, err := tx.GetDoc(kindDelegation, envID(env, x.ID), &cur)
				if err != nil {
					return err
				}
				cur.Spent += cost
				if _, err := tx.PutDoc(kindDelegation, envID(env, x.ID), cur, ver); err != nil {
					return err
				}
			}
			return nil
		}
		opReq.Identity = id
		d = eng.PreauthorizeOperation(opReq)
		return nil
	})
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	record := func(outcome, reason string, extra map[string]any) error {
		detail := map[string]any{"sample": simulate.Sample{Operation: &opReq}, "trace": d.Trace, "policy": d.Policy, "revision": d.Revision, "workload": workload, "intent": req.Intent}
		for k, v := range extra {
			detail[k] = v
		}
		return s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: id.Subject, Action: "decision.operation", Resource: "operation/" + op, Outcome: outcome, Reason: reason, Detail: mustJSON(detail)})
		})
	}
	if apiErr != nil {
		record("deny", apiErr.Code, map[string]any{"delegation": req.Delegation})
		s.instanceFail(w, apiErr)
		return
	}
	if !d.Allow {
		record("deny", d.Reason, nil)
		s.instanceFail(w, denied(d))
		return
	}
	ttl := d.Grant.TTL
	claims := grant.Claims{
		Audience: d.Grant.Audience, Tenant: tenant, Environment: env, Subject: id.Subject, Service: workload, Operation: op, Resource: req.Resource.ID,
		ParamsHash: phash, Intent: req.Intent, PolicyRevision: rev.Number, Confirm: grant.Confirm{JKT: jkt}, MaxUses: d.Grant.MaxUses,
		Limits: d.Grant.Limits, Policy: d.Policy, Amount: req.Amount, Groups: id.Groups, Roles: id.Roles,
	}
	if dlg != nil {
		claims.Session, claims.Parent = dlg.ID, dlg.Root
		if dlg.ID == dlg.Root {
			claims.Parent = ""
		}
		claims.Budget, claims.Tools = dlg.Budget-dlg.Spent-cost, dlg.Tools
		if left := dlg.ExpiresAt.Sub(s.now()); left < ttl {
			ttl = left
		}
	}
	compact, issued, err := s.issuer().Issue(claims, ttl)
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	if err := record("ok", "", map[string]any{"grant": issued.ID, "delegation": req.Delegation}); err != nil {
		s.instanceFail(w, fail(http.StatusServiceUnavailable, "audit_unavailable", "the decision could not be recorded, so no grant was issued"))
		return
	}
	writeJSON(w, http.StatusOK, nil, AuthorizeResponse{Grant: compact, Audience: d.Grant.Audience, ExpiresAt: issued.Expires, Policy: d.Policy, Revision: rev.Number, Trace: d.Trace, Limits: d.Grant.Limits})
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- delegations -----------------------------------------------------------

// delegationChain returns the delegation and its ancestors, child first.
func delegationChain(tx store.Tx, env, id string) ([]Delegation, error) {
	var out []Delegation
	for id != "" {
		var d Delegation
		if _, err := tx.GetDoc(kindDelegation, envID(env, id), &d); err != nil {
			return nil, err
		}
		out = append(out, d)
		if len(out) > 16 {
			return nil, errors.New("delegation chain too long")
		}
		id = d.Parent
	}
	return out, nil
}

type delegationBody struct {
	Environment string          `json:"environment"`
	Agent       string          `json:"agent"`
	Task        string          `json:"task"`
	Tools       []string        `json:"tools"`
	Budget      int64           `json:"budget"`
	Minutes     int             `json:"minutes"`
	JWK         json.RawMessage `json:"jwk"`
}

func (b *delegationBody) check() (string, error) {
	if !nameRe.MatchString(b.Agent) || b.Task == "" || len(b.Tools) == 0 || b.Budget <= 0 || b.Minutes <= 0 || b.Minutes > 24*60 {
		return "", fail(http.StatusBadRequest, "invalid_delegation", "a task needs an agent, a description, tools, a positive budget and a deadline of at most a day")
	}
	jkt, _, err := clientKey(b.JWK)
	if err != nil {
		return "", fail(http.StatusBadRequest, "key_required", "the agent's key (jwk) is required")
	}
	return jkt, nil
}

// createDelegation lets a user hand a bounded task to an AI agent: named
// tools, a spend ceiling and a deadline. The agent acts as the user, never
// with more than the user's own rights.
func (s *Server) createDelegation(c *reqCtx) (*response, error) {
	var b delegationBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	jkt, err := b.check()
	if err != nil {
		return nil, err
	}
	id := "dlg-" + grant.NewID()
	d := Delegation{ID: id, Environment: env, Owner: c.p.Subject, Agent: b.Agent, Task: b.Task, Root: id, Tools: b.Tools, Budget: b.Budget, Key: jkt,
		Groups: c.p.Groups, Roles: c.p.Roles, CreatedAt: s.now(), ExpiresAt: s.now().Add(time.Duration(b.Minutes) * time.Minute)}
	err = s.tx(c, func(tx store.Tx) error {
		if _, err := tx.PutDoc(kindDelegation, envID(env, id), d, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("delegation.create", "delegation/"+id, "ok", "", map[string]any{"agent": b.Agent, "task": b.Task, "tools": b.Tools, "budget": b.Budget, "expiresAt": d.ExpiresAt}))
	})
	if err != nil {
		return nil, err
	}
	return created(d)
}

// delegateChild lets a task hand part of itself to a sub-agent. The child
// gets the intersection of what it asks for and what the parent has, cannot
// outlive the parent, cannot hold more budget than the parent has left, and
// the chain has a fixed maximum depth.
func (s *Server) delegateChild(w http.ResponseWriter, r *http.Request) {
	peer, ok := s.workloadPeer(w, r)
	if !ok {
		return
	}
	raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var b delegationBody
	if err := json.Unmarshal(raw, &b); err != nil {
		s.instanceFail(w, fail(http.StatusBadRequest, "body_malformed", "the body is not valid JSON"))
		return
	}
	jkt, err := b.check()
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	parentID := r.PathValue("id")
	if err := s.consistent(r.Context(), peer.Tenant, peer.Environment); err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	pjkt, err := s.checkProof(r.Context(), r.Header.Get(ProofHeader), parentID)
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	env := peer.Environment
	var child Delegation
	var apiErr *apiError
	err = s.Store.Tx(r.Context(), peer.Tenant, func(tx store.Tx) error {
		apiErr = nil
		chain, err := delegationChain(tx, env, parentID)
		if err != nil {
			apiErr = fail(http.StatusForbidden, "delegation_invalid", "the task is unknown")
			return nil
		}
		parent := chain[0]
		now := s.now()
		if parent.Key != pjkt {
			apiErr = fail(http.StatusForbidden, "proof_key_mismatch", "only the task itself can delegate")
			return nil
		}
		for _, x := range chain {
			if x.RevokedAt != nil || !now.Before(x.ExpiresAt) {
				apiErr = fail(http.StatusForbidden, "delegation_ended", "the task or one of its parents has ended")
				return nil
			}
		}
		if parent.Depth+1 >= s.Config.MaxDelegationDepth {
			apiErr = fail(http.StatusForbidden, "delegation_too_deep", "tasks cannot be delegated further")
			return nil
		}
		var tools []string
		for _, t := range b.Tools {
			if contains(parent.Tools, t) {
				tools = append(tools, t)
			}
		}
		if len(tools) == 0 {
			apiErr = fail(http.StatusForbidden, "tool_not_delegated", "none of the requested tools are available to the parent task")
			return nil
		}
		budget := b.Budget
		if left := parent.Budget - parent.Spent; budget > left {
			budget = left
		}
		if budget <= 0 {
			apiErr = fail(http.StatusTooManyRequests, "delegation_budget_exhausted", "the parent task has no budget left")
			return nil
		}
		expires := now.Add(time.Duration(b.Minutes) * time.Minute)
		if expires.After(parent.ExpiresAt) {
			expires = parent.ExpiresAt
		}
		id := "dlg-" + grant.NewID()
		child = Delegation{ID: id, Environment: env, Owner: parent.Owner, Agent: b.Agent, Task: b.Task, Parent: parent.ID, Root: parent.Root, Depth: parent.Depth + 1,
			Tools: tools, Budget: budget, Key: jkt, Groups: parent.Groups, Roles: parent.Roles, CreatedAt: now, ExpiresAt: expires}
		if _, err := tx.PutDoc(kindDelegation, envID(env, id), child, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: parent.Owner, Action: "delegation.child", Resource: "delegation/" + id, Outcome: "ok",
			Detail: mustJSON(map[string]any{"parent": parent.ID, "root": parent.Root, "agent": b.Agent, "tools": tools, "budget": budget, "depth": child.Depth})})
	})
	if err != nil {
		s.instanceFail(w, mapError(err))
		return
	}
	if apiErr != nil {
		s.instanceFail(w, apiErr)
		return
	}
	writeJSON(w, http.StatusCreated, nil, child)
}

func (s *Server) listDelegations(c *reqCtx) (*response, error) {
	var all []Delegation
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		all, err = listEnv[Delegation](tx, kindDelegation, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	admin := c.need(authn.RoleOperator, authn.RoleAuditor, authn.RoleSecurityReviewer) == nil
	out := []Delegation{}
	for _, d := range all {
		if admin || d.Owner == c.p.Subject {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return ok(map[string]any{"environment": c.env, "delegations": out})
}

// revokeDelegation ends a task and every task derived from it.
func (s *Server) revokeDelegation(c *reqCtx) (*response, error) {
	var b revokeBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	var ended []string
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		ended = nil
		var d Delegation
		if _, err := tx.GetDoc(kindDelegation, envID(c.env, id), &d); err != nil {
			return err
		}
		if d.Owner != c.p.Subject && c.need(authn.RoleOperator) != nil {
			return errNotFound
		}
		all, err := listEnv[Delegation](tx, kindDelegation, c.env)
		if err != nil {
			return err
		}
		// Collect the task and all of its descendants.
		doomed := map[string]bool{id: true}
		for changed := true; changed; {
			changed = false
			for _, x := range all {
				if x.Parent != "" && doomed[x.Parent] && !doomed[x.ID] {
					doomed[x.ID], changed = true, true
				}
			}
		}
		now := s.now()
		for _, x := range all {
			if !doomed[x.ID] {
				continue
			}
			ended = append(ended, x.ID)
			if x.RevokedAt != nil {
				continue
			}
			var cur Delegation
			ver, err := tx.GetDoc(kindDelegation, envID(c.env, x.ID), &cur)
			if err != nil {
				return err
			}
			cur.RevokedAt = &now
			if _, err := tx.PutDoc(kindDelegation, envID(c.env, x.ID), cur, ver); err != nil {
				return err
			}
		}
		sort.Strings(ended)
		if epoch, err = s.revoke(tx, c.env, revocation.Set{Sessions: ended}); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("delegation.revoke", "delegation/"+id, "ok", b.Reason, map[string]any{"ended": ended, "epoch": epoch, "incident": b.Incident}))
	})
	if err != nil {
		return nil, err
	}
	s.hub.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"delegation": id, "ended": ended, "epoch": epoch})
}
