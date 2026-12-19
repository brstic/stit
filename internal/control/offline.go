package control

import (
	"encoding/json"
	"net/http"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

// An offline package carries to an instance without a network path to the
// control plane what a sync would have carried: a freshly signed bundle for
// that instance and the current revocation list, signed now. The connector
// accepts it in place of a sync only when its configuration allows offline
// operation, and only while the revocation notice is younger than the age
// it allows; it never brings a lease, so critical services stay suspended.

// OfflinePackage is the file an operator carries to the site.
type OfflinePackage struct {
	Instance    string          `json:"instance"`
	Bundle      json.RawMessage `json:"bundle"`
	Revocations json.RawMessage `json:"revocations"`
}

func (s *Server) offlinePackage(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	name := c.r.PathValue("name")
	var inst Instance
	var rset revocation.Set
	if err := s.tx(c, func(tx store.Tx) error {
		if _, err := tx.GetDoc(kindInstance, envID(c.env, name), &inst); err != nil {
			return err
		}
		var err error
		rset, err = tx.Revocations(c.env)
		return err
	}); err != nil {
		return nil, err
	}
	env0, err := s.mintBundle(c.r.Context(), c.p.Tenant, c.env, name, true)
	if err != nil {
		return nil, err
	}
	if env0 == nil {
		return nil, fail(http.StatusConflict, "no_policy", "no policy is released for this instance")
	}
	notice, err := revocation.SealNotice(revocation.Notice{Tenant: c.p.Tenant, Environment: c.env, IssuedAt: s.now().Unix(), Set: rset}, s.Keys.Revocation.ID, s.Keys.Revocation.Signer())
	if err != nil {
		return nil, err
	}
	if err := s.tx(c, func(tx store.Tx) error {
		return tx.AppendAudit(c.audit("instance.offline_package", "instance/"+name, "ok", "", map[string]any{"epoch": rset.Epoch}))
	}); err != nil {
		return nil, err
	}
	return ok(OfflinePackage{Instance: name, Bundle: env0.Marshal(), Revocations: notice.Marshal()})
}
