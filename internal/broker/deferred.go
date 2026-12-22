package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

// KindDeferred is an operation that waits for a budget.
const KindDeferred = "deferred"

const (
	// Waiting operations are bounded, or the queue would be a way around
	// the budget it exists for.
	deferredPerPerson = 10
	deferredPerTenant = 1000
	// deferredHold is how long one replica has an operation to itself. A
	// replica that dies in the middle loses it to another after that; the
	// intent keeps the effect single.
	deferredHold = time.Minute
	// deferredRetry is the pause after a state that passes by itself.
	deferredRetry = 10 * time.Second
)

// Deferred is an accepted operation. It keeps what the grant established
// about the caller. It is not a permission: everything that can have changed
// is decided again when its turn comes.
type Deferred struct {
	Claims   grant.Claims   `json:"claims"`
	KeyID    string         `json:"kid"`
	Workload string         `json:"workload"`
	Params   map[string]any `json:"params"`
	Created  time.Time      `json:"created"`
	Until    time.Time      `json:"until"`
	NotNow   time.Time      `json:"notBefore"`
}

// Waiting is what the caller is told instead of a result.
type Waiting struct {
	Until int64 `json:"until"`
}

func deferredID(c *grant.Claims) string {
	sum := sha256.Sum256([]byte(c.Subject + "\x00" + c.Service + "\x00" + c.Operation + "\x00" + c.Intent))
	return hex.EncodeToString(sum[:16])
}

// deferrable reports whether an operation that found its budget empty may
// wait. The rule has to say so, and the effect has to be one that is bound to
// an intent and can be looked up afterwards. What needs a second person does
// not wait, because an approval is for now; nor does a delegated task, whose
// own end may come first.
func deferrable(op Operation, pol *policy.OperationPolicy, c *grant.Claims, wait time.Duration) bool {
	s := pol.Spec
	return s.DeferSeconds > 0 && s.Binding && op.Completed != nil &&
		wait <= time.Duration(s.DeferSeconds)*time.Second &&
		(s.Limits.ApprovalAbove == 0 || c.Amount <= s.Limits.ApprovalAbove) &&
		c.Parent == "" && len(c.Tools) == 0
}

// postpone keeps the operation for later. A nil result without a failure
// means that the queue has no room.
func (b *Broker) postpone(ctx context.Context, compact string, call *Call, workload string, wait time.Duration) (*Waiting, *Failure) {
	tok, err := jose.Parse(compact, grant.TypGrant)
	if err != nil {
		return nil, refuse(http.StatusForbidden, string(grant.ReasonMalformed), err.Error())
	}
	now := b.now()
	job := Deferred{Claims: *call.Claims, KeyID: tok.Header.Kid, Workload: workload, Params: call.Params, Created: now,
		Until: now.Add(time.Duration(call.Policy.Spec.DeferSeconds) * time.Second), NotNow: now.Add(wait)}
	id := deferredID(call.Claims)
	var out *Waiting
	var fail *Failure
	err = b.Store.Tx(ctx, call.Claims.Tenant, func(tx store.Tx) error {
		out, fail = nil, nil
		var prior Deferred
		switch _, err := tx.GetDoc(KindDeferred, id, &prior); {
		case err == nil:
			if prior.Claims.Amount != job.Claims.Amount || prior.Claims.ParamsHash != job.Claims.ParamsHash || prior.Claims.Resource != job.Claims.Resource {
				fail = refuse(http.StatusConflict, CodeConflict, "this intent already waits with another content")
				return nil
			}
			out = &Waiting{Until: prior.Until.Unix()}
			return nil
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
		all, mine := 0, 0
		if err := eachDeferred(tx, func(_ store.Doc, d Deferred) error {
			all++
			if d.Claims.Subject == job.Claims.Subject {
				mine++
			}
			return nil
		}); err != nil {
			return err
		}
		if all >= deferredPerTenant || mine >= deferredPerPerson {
			return nil
		}
		if _, err := tx.PutDoc(KindDeferred, id, job, store.MustCreate); err != nil {
			return err
		}
		out = &Waiting{Until: job.Until.Unix()}
		return tx.AppendAudit(&store.AuditEvent{Source: b.Audience, Actor: job.Claims.Subject, Action: "operation.deferred", Resource: call.Resource.Type + "/" + job.Claims.Resource, Outcome: "ok",
			Detail: mustJSON(map[string]any{"operation": job.Claims.Operation, "intent": job.Claims.Intent, "amount": job.Claims.Amount, "until": job.Until.Unix(), "grant": job.Claims.ID})})
	})
	if err != nil {
		return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
	}
	return out, fail
}

func eachDeferred(tx store.Tx, fn func(store.Doc, Deferred) error) error {
	after := ""
	for {
		docs, err := tx.ListDocs(KindDeferred, after, 200)
		if err != nil {
			return err
		}
		for _, d := range docs {
			after = d.ID
			var j Deferred
			if err := jsonUnmarshal(d.Body, &j); err != nil {
				return err
			}
			if err := fn(d, j); err != nil {
				return err
			}
		}
		if len(docs) < 200 {
			return nil
		}
	}
}

// RunDeferred performs the waiting operations whose turn has come, oldest
// first, and returns how many took place and how many ended without effect.
func RunDeferred(ctx context.Context, b *Broker, tenant string) (done, dropped int, err error) {
	type item struct {
		id  string
		ver int64
		job Deferred
	}
	var due []item
	now := b.now()
	err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		due = nil
		return eachDeferred(tx, func(d store.Doc, j Deferred) error {
			if !now.Before(j.NotNow) || !now.Before(j.Until) {
				due = append(due, item{d.ID, d.Version, j})
			}
			return nil
		})
	})
	if err != nil {
		return 0, 0, err
	}
	sort.Slice(due, func(i, j int) bool { return due[i].job.Created.Before(due[j].job.Created) })
	for _, it := range due {
		if ctx.Err() != nil {
			return done, dropped, ctx.Err()
		}
		// One replica takes it; the others see another version.
		held := it.job
		held.NotNow = b.now().Add(deferredHold)
		var ver int64
		err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			var err error
			ver, err = tx.PutDoc(KindDeferred, it.id, held, it.ver)
			return err
		})
		if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return done, dropped, err
		}
		fail, again := b.runDeferred(ctx, &it.job)
		outcome := ""
		switch {
		case fail == nil:
			done++
		case again > 0 && b.now().Add(again).Before(it.job.Until):
			held.NotNow = b.now().Add(again)
			if err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
				_, err := tx.PutDoc(KindDeferred, it.id, held, ver)
				return err
			}); err != nil && !errors.Is(err, store.ErrConflict) {
				return done, dropped, err
			}
			continue
		default:
			dropped++
			outcome = fail.Code
			b.count("deferred_dropped:" + fail.Code)
		}
		err = b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			if err := tx.DeleteDoc(KindDeferred, it.id); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if outcome == "" {
				return nil
			}
			c := it.job.Claims
			return tx.AppendAudit(&store.AuditEvent{Source: b.Audience, Actor: c.Subject, Action: "operation.deferred", Resource: c.Operation + "/" + c.Resource, Outcome: "denied",
				Detail: mustJSON(map[string]any{"operation": c.Operation, "intent": c.Intent, "amount": c.Amount, "reason": outcome, "grant": c.ID})})
		})
		if err != nil {
			return done, dropped, err
		}
	}
	return done, dropped, nil
}

// runDeferred decides again and performs one operation. again is positive
// when the refusal may pass by itself.
func (b *Broker) runDeferred(ctx context.Context, j *Deferred) (f *Failure, again time.Duration) {
	c := &j.Claims
	if !b.now().Before(j.Until) {
		return refuse(http.StatusGone, "deferral_expired", ""), 0
	}
	act := b.Source.Current()
	if act == nil {
		return refuse(http.StatusServiceUnavailable, CodeNoPolicy, ""), deferredRetry
	}
	// The revocations are only as good as the last contact, and nobody is
	// waiting for the answer: without a lease no broker works off its queue.
	if !b.Source.LeaseValid() {
		return refuse(http.StatusServiceUnavailable, CodeLease, ""), deferredRetry
	}
	if _, trusted := b.Trusted[j.KeyID]; !trusted || b.Source.Revoked().Revoked(revocation.Subject{GrantID: c.ID, Session: c.Session, Parent: c.Parent, KeyID: j.KeyID, Tenant: c.Tenant, Subject: c.Subject, IssuedAt: c.IssuedAt}) {
		return refuse(http.StatusForbidden, string(grant.ReasonRevoked), ""), 0
	}
	op, known := b.ops[c.Operation]
	var pol *policy.OperationPolicy
	for _, o := range act.Set.Operations {
		if o.Metadata.Name == c.Policy {
			pol = o
		}
	}
	if !known || pol == nil || pol.Spec.Grant.Audience != b.Audience || !deferrable(op, pol, c, 0) {
		return refuse(http.StatusForbidden, decision.ReasonNoPolicy, "rule "+c.Policy), 0
	}
	// The object as it is now, not as a cache remembers it.
	b.Invalidate(c.Tenant, op.ResourceType, c.Resource)
	rec, err := b.load(ctx, c.Tenant, op, c.Resource)
	if err != nil {
		return refuse(http.StatusServiceUnavailable, CodeStore, err.Error()), deferredRetry
	}
	res := describe(op, rec)
	res.Type, res.ID = op.ResourceType, c.Resource
	id := decision.Identity{Verified: true, Tenant: c.Tenant, Environment: c.Environment, Subject: c.Subject, Groups: c.Groups, Roles: c.Roles, Workload: j.Workload}
	call := &Call{Context: ctx, Broker: b, Claims: c, Policy: pol, Identity: id, Resource: res, Record: rec, Params: j.Params, Amount: c.Amount}
	found := false
	if err := b.Store.Tx(ctx, c.Tenant, func(tx store.Tx) error {
		var err error
		_, found, err = op.Completed(tx, call)
		return err
	}); err != nil {
		return refuse(http.StatusServiceUnavailable, CodeStore, err.Error()), deferredRetry
	}
	if found {
		return nil, 0
	}
	d := act.Engine.CompleteOperation(ctx, c.Policy, decision.OperationRequest{Identity: id, Workload: j.Workload, Operation: c.Operation, Resource: res, Amount: c.Amount})
	if !d.Allow {
		f := refuse(decisionStatus(d.Reason), d.Reason, d.Stage)
		switch f.Status {
		case http.StatusTooManyRequests:
			return f, max(d.RetryAfter, time.Second)
		case http.StatusServiceUnavailable:
			return f, deferredRetry
		}
		return f, 0
	}
	if d.NeedsApproval {
		return refuse(http.StatusForbidden, CodeApprovalNeed, ""), 0
	}
	if f := b.record(true, audit.Event{Type: "broker.operation", Tenant: c.Tenant, Service: b.Audience, Subject: c.Subject, Grant: c.ID, Session: c.Session, Reason: "ok",
		Detail: map[string]any{"operation": c.Operation, "resource": c.Resource, "workload": j.Workload, "policy": c.Policy, "intent": c.Intent, "amount": c.Amount, "deferred": true, "cost": max(pol.Spec.Budgets.Cost, 1), "objects": 1}}); f != nil {
		return f, deferredRetry
	}
	if _, f := op.Run(call); f != nil {
		if f.Status == http.StatusServiceUnavailable {
			return f, deferredRetry
		}
		return f, 0
	}
	b.count("executed:" + c.Operation)
	return nil, 0
}
