package control

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/store"
)

// The keys a person holds. One key is a way to be locked out: a further one
// can be registered only with one already there. So people who approve and
// release policy keep two that are bound to their device (a passkey that is
// synchronised lives and dies with one account), in two places. The spare
// signs them in when the first is lost, and removes it.

// personalKeys reads a person's passkeys, oldest first.
func personalKeys(tx store.Tx, subject string) ([]storedPasskey, error) {
	var out []storedPasskey
	u, versions, err := loadPasskeyUser(tx, "", subject)
	if err != nil {
		return nil, err
	}
	for _, cr := range u.creds {
		var p storedPasskey
		id := credKey(subject, cr.ID)
		if _, known := versions[id]; !known {
			continue
		}
		if _, err := tx.GetDoc(kindPasskey, id, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// hardware reports whether the key cannot be copied off its device: by the
// word of its maker if attestation is asked for, by its own otherwise.
func (w *WebAuthnConfig) hardware(p storedPasskey) bool {
	if p.Credential.Flags.BackupEligible {
		return false
	}
	if w.Attestation == nil {
		return true
	}
	_, ok := w.Attestation.model(p)
	return ok
}

func (p storedPasskey) id() string {
	return base64.RawURLEncoding.EncodeToString(p.Credential.ID)
}

// spareKey refuses a change to those who hold fewer hardware keys than
// asked for, and one confirmed with a key that is not among them. It stands before approving and releasing policy and before the
// management document, never before what takes rights away, halts, rolls
// back or opens emergency access: those cannot wait for a second key.
func (s *Server) spareKey(c *reqCtx) error {
	w := s.Config.WebAuthn
	if w == nil || w.HardwareKeys <= 0 {
		return nil
	}
	n, used := 0, s.steppedUpWith(c, s.Config.PrivilegedFreshness)
	soft := false
	if err := s.tx(c, func(tx store.Tx) error {
		n, soft = 0, false
		keys, err := personalKeys(tx, c.p.Subject)
		for _, k := range keys {
			if w.hardware(k) {
				n++
			} else if k.id() == used {
				soft = true
			}
		}
		return err
	}); err != nil {
		return err
	}
	if n < w.HardwareKeys {
		return fail(http.StatusForbidden, "spare_key_required", "this change needs %d registered hardware keys, so that losing one does not lock you out; you have %d", w.HardwareKeys, n)
	}
	if soft {
		return fail(http.StatusForbidden, "hardware_key_required", "confirm this change with one of your hardware keys; the passkey you confirmed with is not one")
	}
	return nil
}

func (s *Server) listPasskeys(c *reqCtx) (*response, error) {
	if _, err := s.relyingParty(); err != nil {
		return nil, err
	}
	out := []map[string]any{}
	err := s.tx(c, func(tx store.Tx) error {
		out = out[:0]
		keys, err := personalKeys(tx, c.p.Subject)
		if err != nil {
			return err
		}
		for _, k := range keys {
			m := map[string]any{"id": k.id(), "hardware": s.Config.WebAuthn.hardware(k)}
			if a := s.Config.WebAuthn.Attestation; a != nil {
				if name, ok := a.model(k); ok {
					m["model"] = name
				}
			}
			for name, at := range map[string]time.Time{"created": k.Created, "lastUsed": k.LastUsed} {
				if !at.IsZero() {
					m[name] = at
				}
			}
			out = append(out, m)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"passkeys": out, "required": s.Config.WebAuthn.HardwareKeys, "attestation": s.Config.WebAuthn.Attestation != nil})
}

// removePasskey takes away a lost key. It needs another one, proved in this
// sign-in: whoever found the lost key cannot use it to remove the rest.
func (s *Server) removePasskey(c *reqCtx) (*response, error) {
	if _, err := s.relyingParty(); err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "invalid_value", "the key id cannot be read")
	}
	if with := s.steppedUpWith(c, s.Config.PrivilegedFreshness); with == "" || with == id {
		return nil, auditRefusal(s, c, fail(http.StatusForbidden, "passkey_required", "removing a key needs a step-up with another one of yours"), "passkey.remove")
	}
	err = s.tx(c, func(tx store.Tx) error {
		var p storedPasskey
		if _, err := tx.GetDoc(kindPasskey, credKey(c.p.Subject, raw), &p); errors.Is(err, store.ErrNotFound) {
			return fail(http.StatusNotFound, "passkey_unknown", "you have no such key")
		} else if err != nil {
			return err
		}
		if err := tx.DeleteDoc(kindPasskey, credKey(c.p.Subject, raw)); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("passkey.remove", "subject/"+c.p.Subject, "ok", "", map[string]any{"credential": id}))
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"removed": id})
}

// resetPasskeys is for a person who lost every key: somebody else, whose own
// sign-in is strong, removes them. The person then registers new ones after
// a fresh sign-in at the identity provider, as at the beginning.
func (s *Server) resetPasskeys(c *reqCtx) (*response, error) {
	if _, err := s.relyingParty(); err != nil {
		return nil, err
	}
	if err := s.privileged(c, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	var b struct {
		Reason string `json:"reason"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	subject := c.r.PathValue("subject")
	if subject == c.p.Subject {
		return nil, fail(http.StatusForbidden, "self_reset", "another person has to do this for you")
	}
	if b.Reason == "" {
		return nil, fail(http.StatusBadRequest, "missing_reason", "say how you know that it is this person who asks")
	}
	n := 0
	err := s.tx(c, func(tx store.Tx) error {
		keys, err := personalKeys(tx, subject)
		if err != nil {
			return err
		}
		if n = len(keys); n == 0 {
			return fail(http.StatusNotFound, "passkey_none", "this person has no keys")
		}
		for _, k := range keys {
			if err := tx.DeleteDoc(kindPasskey, credKey(subject, k.Credential.ID)); err != nil {
				return err
			}
		}
		detail, _ := json.Marshal(map[string]any{"count": n})
		return tx.AppendAudit(c.audit("passkey.reset", "subject/"+subject, "ok", b.Reason, json.RawMessage(detail)))
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"subject": subject, "removed": n})
}
