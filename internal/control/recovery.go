package control

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

const kindRecovery = "recovery"

// Recovery records that this control plane holds less than it once
// published: an enforcement point reported a revocation epoch higher than
// the one in the database. That happens after a restore from a backup taken
// before a revocation. The database can no longer say who was revoked, so
// until an operator reconciles, nothing new is authorised.
type Recovery struct {
	Environment string    `json:"environment"`
	DetectedAt  time.Time `json:"detectedAt"`
	// Instance that reported the newer state first.
	Instance string `json:"instance"`
	// Held is the epoch in the database, Reported the highest epoch any
	// instance has reported since.
	Held     int64 `json:"held"`
	Reported int64 `json:"reported"`
}

// newWork lists the calls that create access, tasks or policy. They are
// refused while the state is known to be inconsistent. Reading, revoking,
// freezing and reconciling stay available.
var newWork = map[string]bool{
	"POST /v1/sessions":                    true,
	"POST /v1/break-glass":                 true,
	"POST /v1/operations/{name}/approvals": true,
	"POST /v1/delegations":                 true,
	"POST /v1/releases":                    true,
	"POST /v1/policies/{number}/approvals": true,
}

var errInconsistent = fail(http.StatusServiceUnavailable, "state_inconsistent", "the control plane was restored to a state older than what it had published; an operator must reconcile before new access is issued")

// consistent returns errInconsistent while a recovery is open.
func (s *Server) consistent(ctx context.Context, tenant, env string) error {
	open := false
	err := s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		var rec Recovery
		_, err := tx.GetDoc(kindRecovery, envID(env, "state"), &rec)
		if errors.Is(err, store.ErrNotFound) {
			open = false
			return nil
		}
		open = err == nil
		return err
	})
	if err != nil {
		return err
	}
	if open {
		return errInconsistent
	}
	return nil
}

// noteEpoch is called inside the sync transaction with the epoch an instance
// reports and the one held here.
func (s *Server) noteEpoch(tx store.Tx, env, instance string, reported, held int64) error {
	if reported <= held {
		return nil
	}
	var rec Recovery
	ver, err := tx.GetDoc(kindRecovery, envID(env, "state"), &rec)
	switch {
	case errors.Is(err, store.ErrNotFound):
		rec = Recovery{Environment: env, DetectedAt: s.now(), Instance: instance, Held: held, Reported: reported}
		if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "control", Action: "control.state_regressed", Resource: "environment/" + env, Outcome: "deny", Reason: "revocations_older_than_published",
			Detail: mustJSON(map[string]any{"instance": instance, "held": held, "reported": reported})}); err != nil {
			return err
		}
		ver = store.MustCreate
	case err != nil:
		return err
	case reported <= rec.Reported:
		return nil
	default:
		rec.Reported = reported
	}
	_, err = tx.PutDoc(kindRecovery, envID(env, "state"), rec, ver)
	return err
}

func (s *Server) getRecovery(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var rec *Recovery
	err := s.tx(c, func(tx store.Tx) error {
		var r Recovery
		_, err := tx.GetDoc(kindRecovery, envID(c.env, "state"), &r)
		if errors.Is(err, store.ErrNotFound) {
			rec = nil
			return nil
		}
		rec = &r
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"consistent": rec == nil, "recovery": rec})
}

// reconcile closes a recovery the only way that is safe without knowing what
// was lost: everything issued up to now is void for every subject of the
// organisation, and the epoch moves past whatever any instance has seen.
// People sign in again; what was revoked before the restore stays revoked,
// because enforcement points never drop an entry and nothing older than now
// is honoured anywhere.
//
// With "everything" it does the same without a recovery: after keys were
// stolen the database knows it all, and what was issued is void all the same.
func (s *Server) reconcile(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b struct {
		revokeBody
		Everything bool `json:"everything"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	if b.Reason == "" {
		return nil, fail(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	var epoch int64
	var rec Recovery
	err := s.tx(c, func(tx store.Tx) error {
		rec = Recovery{}
		_, err := tx.GetDoc(kindRecovery, envID(c.env, "state"), &rec)
		open := err == nil
		if err != nil && !(b.Everything && errors.Is(err, store.ErrNotFound)) {
			return err
		}
		set, err := tx.AppendRevocation(c.env, revocation.Set{Epoch: rec.Reported + 1, Subjects: map[string]int64{c.p.Tenant + "/" + revocation.AllSubjects: s.now().Unix()}})
		if err != nil {
			return err
		}
		epoch = set.Epoch
		if open {
			if err := tx.DeleteDoc(kindRecovery, envID(c.env, "state")); err != nil {
				return err
			}
		}
		return tx.AppendAudit(c.audit("control.reconcile", "environment/"+c.env, "ok", b.Reason, map[string]any{"held": rec.Held, "reported": rec.Reported, "epoch": epoch, "incident": b.Incident}))
	})
	if err != nil {
		return nil, err
	}
	s.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"epoch": epoch, "confirmations": "/v1/revocations?epoch=" + itoa(epoch)})
}
