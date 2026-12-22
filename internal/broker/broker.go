// Package broker is the operation broker (specification §5.3): the component
// that holds what the application must not hold - database access, payment
// records, the path to the licence signer - and exposes only named business
// operations on one authoritative object.
//
// The application reaches a broker with a grant the issuer bound to one
// operation, one object, exact parameters and amount, and to the
// application's own key. The broker checks the grant itself, finds the real
// object in its own records, and decides on that object: ownership, payment
// state, limits, shared budgets, independent approval. There is no generic
// method. An application that has been taken over can ask for anything; it
// gets what its current user could have got anyway, and nothing twice.
package broker

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/brstic/stit/internal/approval"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/strictjson"
)

// Failure is a refusal with a stable code.
type Failure struct {
	Status int
	Code   string
	Detail string
	// Retry, when known, is how long until asking again makes sense.
	Retry time.Duration
}

func (f *Failure) Error() string { return "broker: " + f.Code }

func refuse(status int, code, detail string) *Failure {
	return &Failure{Status: status, Code: code, Detail: detail}
}

// Codes of refusals the broker adds to grant and decision reasons.
const (
	CodeIdentity     = "identity_required"
	CodeUnknownOp    = "operation_unknown"
	CodeMalformed    = "request_malformed"
	CodeNoPolicy     = "policy_unavailable"
	CodeLease        = "lease_expired"
	CodeWorkload     = "workload_revoked"
	CodeAudit        = "audit_unavailable"
	CodeBinding      = "grant_not_bound_to_request"
	CodeApprovalNeed = "approval_required"
	CodeApprovalBad  = "approval_invalid"
	CodeApprovalDiff = "approval_mismatch"
	CodeApprovalUsed = "approval_already_used"
	CodeTool         = "tool_not_delegated"
	CodeResult       = "result_too_large"
	CodeConflict     = "outcome_conflict"
	CodeReconciling  = "outcome_reconciling"
	CodeStore        = "store_unavailable"
)

// Call is one operation being executed.
type Call struct {
	Context  context.Context
	Broker   *Broker
	Claims   *grant.Claims
	Policy   *policy.OperationPolicy
	Identity decision.Identity
	Resource decision.Resource
	// Record is the authoritative record the resource was built from.
	Record map[string]any
	Params map[string]any
	Amount int64
}

// Operation is one named business operation.
type Operation struct {
	// ResourceType is the kind of object the operation acts on.
	ResourceType string
	// Load reads the authoritative record of the object. The id comes from
	// the grant; the tenant comes from the transaction.
	Load func(tx store.Tx, id string) (map[string]any, error)
	// Describe turns the record into what the decision engine reasons
	// about. Nil uses the record's own "tenant", "owner" and boolean
	// attributes.
	Describe func(rec map[string]any) decision.Resource
	// Run performs the effect and returns the full result; the broker
	// applies the field and size limits of the policy afterwards.
	Run func(c *Call) (any, *Failure)
	// Completed returns the recorded outcome of exactly this intent, if the
	// effect has already taken place. A caller that lost the answer (its
	// zone died after the commit) asks again with the same intent and is
	// told what happened, instead of "the order already has a refund".
	// Optional; only consulted for binding operations.
	Completed func(tx store.Tx, c *Call) (any, bool, error)
}

// Broker serves the operations of one audience.
type Broker struct {
	// Audience is the grant audience this broker accepts ("orders-broker").
	Audience string
	// Critical brokers do nothing without a current lease.
	Critical bool
	Source   enforce.Source
	Store    store.Store
	// Trusted are the pinned grant issuer keys; Issuer is their owner.
	Trusted map[string]grant.TrustedKey
	Issuer  string
	// Peer identifies the calling workload from its certificate.
	Peer func(*http.Request) (identity.ID, error)
	// Events is the local audit queue. A binding operation whose record
	// cannot be queued is not performed.
	Events *audit.Queue
	Clock  func() time.Time
	Log    *slog.Logger
	// Fault, when set, is called at named points of binding operations; an
	// error stops the operation there as a crash would. Tests use it.
	Fault func(point string) error
	// CacheTTL enables the record cache when positive.
	CacheTTL time.Duration

	ops   map[string]Operation
	cache recordCache
	mu    sync.Mutex
	stats map[string]int64
}

func (b *Broker) now() time.Time {
	if b.Clock != nil {
		return b.Clock()
	}
	return time.Now()
}

// Register adds a named operation.
func (b *Broker) Register(name string, op Operation) {
	if b.ops == nil {
		b.ops = map[string]Operation{}
	}
	b.ops[name] = op
}

// Operations lists the registered operation names.
func (b *Broker) Operations() []string {
	var out []string
	for n := range b.ops {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (b *Broker) count(key string) {
	b.mu.Lock()
	if b.stats == nil {
		b.stats = map[string]int64{}
	}
	b.stats[key]++
	b.mu.Unlock()
}

// Stats returns counters ("executed:<op>", "refused:<code>").
func (b *Broker) Stats() map[string]int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]int64, len(b.stats))
	for k, v := range b.stats {
		out[k] = v
	}
	return out
}

func (b *Broker) fault(point string) *Failure {
	if b.Fault == nil {
		return nil
	}
	if err := b.Fault(point); err != nil {
		return refuse(http.StatusInternalServerError, "interrupted", point)
	}
	return nil
}

// Request is the body of POST /v1/operations/{operation}.
type Request struct {
	Resource struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	} `json:"resource"`
	Params   json.RawMessage `json:"params,omitempty"`
	Amount   int64           `json:"amount,omitempty"`
	Approval string          `json:"approval,omitempty"`
}

// Response is what a successful operation returns.
type Response struct {
	Operation string `json:"operation"`
	Policy    string `json:"policy"`
	Revision  int64  `json:"revision"`
	Result    any    `json:"result"`
	// Replayed marks an answer taken from the record of an earlier
	// execution of the same intent.
	Replayed bool `json:"replayed,omitempty"`
	// Deferred is set instead of a result when the operation was accepted
	// and waits for its budget. Asking again with the same intent tells
	// what became of it.
	Deferred *Waiting `json:"deferred,omitempty"`
}

// Handler returns the broker's HTTP interface.
func (b *Broker) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/operations/{operation}", b.serve)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"audience": b.Audience, "operations": b.Operations(), "policy": b.Source.Current() != nil, "lease": b.Source.LeaseValid()})
	})
	return mux
}

func (b *Broker) serve(w http.ResponseWriter, r *http.Request) {
	op := r.PathValue("operation")
	out, f := b.execute(r, op)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	if f != nil {
		b.count("refused:" + f.Code)
		h.Set("Stit-Reason", f.Code)
		if f.Retry > 0 {
			h.Set("Retry-After", strconv.Itoa(int((f.Retry+time.Second-1)/time.Second)))
		}
		w.WriteHeader(f.Status)
		// The detail stays in the audit record; the caller - possibly a
		// taken-over application - learns the code only.
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": f.Code, "status": f.Status}})
		return
	}
	if out.Deferred != nil {
		b.count("deferred:" + op)
		w.WriteHeader(http.StatusAccepted)
	} else {
		b.count("executed:" + op)
	}
	json.NewEncoder(w).Encode(out)
}

func (b *Broker) record(binding bool, e audit.Event) *Failure {
	if b.Events == nil {
		return nil
	}
	e.Time = b.now().Unix()
	if e.ID == "" {
		e.ID = grant.NewID()
	}
	if binding {
		if _, err := b.Events.Record(e); err != nil {
			return refuse(http.StatusServiceUnavailable, CodeAudit, err.Error())
		}
		return nil
	}
	b.Events.RecordOrCount(e)
	return nil
}

func (b *Broker) execute(r *http.Request, opName string) (*Response, *Failure) {
	ctx := r.Context()
	peer, err := b.Peer(r)
	if err != nil || peer.Role != identity.RoleWorkload {
		return nil, refuse(http.StatusUnauthorized, CodeIdentity, "a workload certificate is required")
	}
	deny := func(f *Failure, c *grant.Claims) (*Response, *Failure) {
		e := audit.Event{Type: "broker.refused", Tenant: peer.Tenant, Service: b.Audience, Reason: f.Code, Detail: map[string]any{"operation": opName, "workload": peer.Name, "detail": f.Detail}}
		if c != nil {
			e.Subject, e.Grant, e.Session = c.Subject, c.ID, c.Session
			e.Detail["resource"] = c.Resource
		}
		b.record(false, e)
		return nil, f
	}
	op, known := b.ops[opName]
	if !known {
		// Only named operations exist. There is nothing generic to fall
		// back to.
		return deny(refuse(http.StatusNotFound, CodeUnknownOp, opName), nil)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return deny(refuse(http.StatusRequestEntityTooLarge, CodeMalformed, "body too large"), nil)
	}
	var req Request
	if err := strictjson.Unmarshal(raw, &req); err != nil || req.Resource.ID == "" || req.Resource.Type != op.ResourceType || req.Amount < 0 {
		return deny(refuse(http.StatusBadRequest, CodeMalformed, "body"), nil)
	}
	phash, params := "", map[string]any{}
	if len(req.Params) > 0 && string(req.Params) != "null" {
		c, err := canon.Canonicalize(req.Params)
		if err != nil {
			return deny(refuse(http.StatusBadRequest, CodeMalformed, "params"), nil)
		}
		phash = canon.HashBytes(c)
		if err := json.Unmarshal(c, &params); err != nil {
			return deny(refuse(http.StatusBadRequest, CodeMalformed, "params must be an object"), nil)
		}
	}
	begin := time.Now()
	act := b.Source.Current()
	if act == nil {
		return deny(refuse(http.StatusServiceUnavailable, CodeNoPolicy, ""), nil)
	}
	if b.Critical && !b.Source.LeaseValid() {
		// Without recent contact with the control plane this broker cannot
		// know about revocations; it stops instead of guessing.
		return deny(refuse(http.StatusServiceUnavailable, CodeLease, ""), nil)
	}

	if b.Source.Revoked().WorkloadVoid(peer.Name, identity.IssuedAt(r.TLS)) {
		return deny(refuse(http.StatusForbidden, CodeWorkload, ""), nil)
	}

	// The grant: signature, audience, lifetime, revocation, proof of
	// possession, and one use - counted in the shared store, so the same
	// grant presented to several replicas at once is accepted by one.
	v := grant.Verifier{Audience: b.Audience, Trusted: b.Trusted, Replay: b.Store, Revocations: b.Source.Revoked(), Clock: b.Clock}
	claims, err := v.Verify(ctx, r.Header.Get("Stit-Grant"), r.Header.Get("Stit-Proof"), grant.Expect{
		Tenant: peer.Tenant, Environment: peer.Environment, Service: peer.Name, Operation: opName, Resource: req.Resource.ID,
	})
	if err != nil {
		reason := string(grant.ReasonOf(err))
		status := http.StatusForbidden
		if reason == string(grant.ReasonUnavailable) {
			status = http.StatusServiceUnavailable
		}
		return deny(refuse(status, reason, err.Error()), nil)
	}
	// What was authorised is what is executed: parameters and amount are
	// part of the grant, and both must be equal - including "none".
	if claims.ParamsHash != phash || claims.Amount != req.Amount || claims.Policy == "" {
		return deny(refuse(http.StatusForbidden, CodeBinding, "parameters or amount differ from the grant"), claims)
	}
	if len(claims.Tools) > 0 && !contains(claims.Tools, opName) {
		return deny(refuse(http.StatusForbidden, CodeTool, ""), claims)
	}
	var pol *policy.OperationPolicy
	for _, o := range act.Set.Operations {
		if o.Metadata.Name == claims.Policy {
			pol = o
		}
	}
	if pol == nil || pol.Spec.Grant.Audience != b.Audience {
		return deny(refuse(http.StatusForbidden, decision.ReasonNoPolicy, "rule "+claims.Policy), claims)
	}
	binding := pol.Spec.Binding
	if binding && claims.Intent == "" {
		return deny(refuse(http.StatusForbidden, CodeBinding, "a binding operation needs an intent"), claims)
	}
	if f := b.fault("after_verify"); f != nil {
		return nil, f
	}

	// The object: found by this broker in its own records, never described
	// by the caller.
	rec, err := b.load(ctx, peer.Tenant, op, req.Resource.ID)
	if err != nil {
		return deny(refuse(http.StatusServiceUnavailable, CodeStore, err.Error()), claims)
	}
	res := describe(op, rec)
	res.Type, res.ID = op.ResourceType, req.Resource.ID
	id := decision.Identity{Verified: true, Tenant: claims.Tenant, Environment: claims.Environment, Subject: claims.Subject, Groups: claims.Groups, Roles: claims.Roles, Workload: peer.Name}
	call := &Call{Context: ctx, Broker: b, Claims: claims, Policy: pol, Identity: id, Resource: res, Record: rec, Params: params, Amount: req.Amount}
	if binding && op.Completed != nil {
		var prior any
		var found bool
		err := b.Store.Tx(ctx, claims.Tenant, func(tx store.Tx) error {
			var err error
			prior, found, err = op.Completed(tx, call)
			return err
		})
		if err != nil {
			return deny(refuse(http.StatusServiceUnavailable, CodeStore, err.Error()), claims)
		}
		if found {
			// Nothing happens here: no check is spent, no budget is
			// charged, no effect is repeated. The answer is the record.
			b.record(false, audit.Event{Type: "broker.operation", Tenant: claims.Tenant, Service: b.Audience, Subject: claims.Subject, Grant: claims.ID, Session: claims.Session, Reason: "replayed",
				Detail: map[string]any{"operation": opName, "resource": req.Resource.ID, "workload": peer.Name, "policy": claims.Policy, "intent": claims.Intent, "amount": req.Amount}})
			result, f := limitResult(prior, pol.Spec.Result)
			if f != nil {
				return deny(f, claims)
			}
			b.count("replayed")
			return &Response{Operation: opName, Policy: claims.Policy, Revision: act.Engine.Revision, Result: result, Replayed: true}, nil
		}
	}
	d := act.Engine.CompleteOperation(ctx, claims.Policy, decision.OperationRequest{Identity: id, Workload: peer.Name, Operation: opName, Resource: res, Amount: req.Amount})
	act.Timing.Observe(time.Since(begin))
	if !d.Allow {
		f := refuse(decisionStatus(d.Reason), d.Reason, d.Stage)
		f.Retry = d.RetryAfter
		if d.Reason == decision.ReasonBudget && deferrable(op, pol, claims, d.RetryAfter) {
			w, bad := b.postpone(ctx, r.Header.Get("Stit-Grant"), call, peer.Name, d.RetryAfter)
			if bad != nil {
				return deny(bad, claims)
			}
			if w != nil {
				return &Response{Operation: opName, Policy: claims.Policy, Revision: d.Revision, Deferred: w}, nil
			}
		}
		return deny(f, claims)
	}
	if d.NeedsApproval {
		if f := b.checkApproval(ctx, req.Approval, pol, claims, peer, phash); f != nil {
			return deny(f, claims)
		}
	}
	// A binding effect is recorded before it happens. If the record cannot
	// be kept, the effect does not happen. A read is recorded after it, when
	// it is known how much it returned.
	ev := audit.Event{Type: "broker.operation", Tenant: claims.Tenant, Service: b.Audience, Subject: claims.Subject, Grant: claims.ID, Session: claims.Session, Reason: "ok",
		Detail: map[string]any{"operation": opName, "resource": req.Resource.ID, "workload": peer.Name, "policy": claims.Policy, "intent": claims.Intent, "amount": req.Amount, "cost": max(pol.Spec.Budgets.Cost, 1), "objects": 1}}
	if binding {
		if f := b.record(true, ev); f != nil {
			return deny(f, claims)
		}
	}
	result, f := op.Run(call)
	if f != nil {
		return deny(f, claims)
	}
	result, f = limitResult(result, pol.Spec.Result)
	if f != nil {
		return deny(f, claims)
	}
	if !binding {
		ev.Detail["objects"] = objects(result)
		if f := b.record(false, ev); f != nil {
			return deny(f, claims)
		}
	}
	if f := b.fault("before_reply"); f != nil {
		return nil, f
	}
	return &Response{Operation: opName, Policy: claims.Policy, Revision: d.Revision, Result: result}, nil
}

func decisionStatus(reason string) int {
	switch reason {
	case decision.ReasonBudget:
		return http.StatusTooManyRequests
	case decision.ReasonPolicyExpired, decision.ReasonDependency:
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func describe(op Operation, rec map[string]any) decision.Resource {
	if rec == nil {
		return decision.Resource{}
	}
	if op.Describe != nil {
		r := op.Describe(rec)
		r.Found = true
		return r
	}
	r := decision.Resource{Found: true, Attrs: map[string]any{}}
	r.Tenant, _ = rec["tenant"].(string)
	r.Owner, _ = rec["owner"].(string)
	for k, v := range rec {
		if b, ok := v.(bool); ok {
			r.Attrs[k] = b
		}
	}
	return r
}

// checkApproval verifies the independent confirmation of a large amount.
func (b *Broker) checkApproval(ctx context.Context, compact string, pol *policy.OperationPolicy, c *grant.Claims, peer identity.ID, phash string) *Failure {
	if compact == "" {
		return refuse(http.StatusForbidden, CodeApprovalNeed, "")
	}
	keys := map[string]ed25519.PublicKey{}
	for kid, k := range b.Trusted {
		keys[kid] = k.Key
	}
	a, err := approval.Verify(compact, keys, b.Issuer, b.now())
	if err != nil {
		return refuse(http.StatusForbidden, CodeApprovalBad, err.Error())
	}
	// Customer, product, amount, parameters: every one of them as approved.
	want := approval.Claims{Audience: b.Audience, Tenant: c.Tenant, Environment: c.Environment, Workload: peer.Name, Operation: c.Operation, Resource: c.Resource,
		ParamsHash: phash, Amount: c.Amount, Intent: c.Intent, Requester: c.Subject}
	if err := a.Covers(want); err != nil {
		return refuse(http.StatusForbidden, CodeApprovalDiff, "")
	}
	if a.Approver == c.Subject {
		return refuse(http.StatusForbidden, CodeApprovalBad, "self approval")
	}
	// One approval confirms one execution.
	_, ok, err := b.Store.Consume(ctx, "approval/"+a.ID, 1, time.Unix(a.Expires, 0))
	if err != nil {
		return refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
	}
	if !ok {
		return refuse(http.StatusForbidden, CodeApprovalUsed, "")
	}
	return nil
}

// limitResult applies the field list, row limit and size limit of the rule.
// The fields are a positive list: what is not named does not leave.
func limitResult(result any, spec policy.ResultSpec) (any, *Failure) {
	project := func(m map[string]any) map[string]any {
		if len(spec.Fields) == 0 {
			return m
		}
		out := make(map[string]any, len(spec.Fields))
		for _, f := range spec.Fields {
			if v, ok := m[f]; ok {
				out[f] = v
			}
		}
		return out
	}
	switch v := result.(type) {
	case map[string]any:
		result = project(v)
	case []map[string]any:
		if spec.MaxRows > 0 && len(v) > spec.MaxRows {
			v = v[:spec.MaxRows]
		}
		rows := make([]map[string]any, 0, len(v))
		for _, row := range v {
			rows = append(rows, project(row))
		}
		result = rows
	}
	if spec.MaxBytes > 0 {
		raw, err := json.Marshal(result)
		if err != nil || int64(len(raw)) > spec.MaxBytes {
			return nil, refuse(http.StatusUnprocessableEntity, CodeResult, "")
		}
	}
	return result, nil
}

// objects is how many records a result gives away.
func objects(result any) int {
	switch v := result.(type) {
	case nil:
		return 0
	case []map[string]any:
		return len(v)
	}
	return 1
}

// recordCache keeps authoritative records for a short time. The key always
// contains the tenant, and a cached record goes through the same decision as
// a fresh one, so the cache can make an answer faster but never wider.
type recordCache struct {
	mu sync.Mutex
	m  map[string]cached
}

type cached struct {
	rec     map[string]any
	expires time.Time
}

func cacheKey(tenant, kind, id string) string { return tenant + "\x00" + kind + "\x00" + id }

func (b *Broker) load(ctx context.Context, tenant string, op Operation, id string) (map[string]any, error) {
	key := cacheKey(tenant, op.ResourceType, id)
	if b.CacheTTL > 0 {
		b.cache.mu.Lock()
		c, ok := b.cache.m[key]
		b.cache.mu.Unlock()
		if ok && b.now().Before(c.expires) {
			b.count("cache_hit")
			return clone(c.rec), nil
		}
	}
	var rec map[string]any
	err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		r, err := op.Load(tx, id)
		if errors.Is(err, store.ErrNotFound) {
			rec = nil
			return nil
		}
		rec = r
		return err
	})
	if err != nil {
		return nil, err
	}
	if b.CacheTTL > 0 && rec != nil {
		b.cache.mu.Lock()
		if b.cache.m == nil {
			b.cache.m = map[string]cached{}
		}
		b.cache.m[key] = cached{rec: clone(rec), expires: b.now().Add(b.CacheTTL)}
		b.cache.mu.Unlock()
	}
	return rec, nil
}

// Invalidate drops a cached record after a write.
func (b *Broker) Invalidate(tenant, kind, id string) {
	b.cache.mu.Lock()
	delete(b.cache.m, cacheKey(tenant, kind, id))
	b.cache.mu.Unlock()
}

func clone(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, _ := json.Marshal(m)
	var out map[string]any
	json.Unmarshal(raw, &out)
	return out
}
