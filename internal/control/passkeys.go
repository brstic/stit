package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/store"
)

// Passkeys: a WebAuthn ceremony in STIT itself, so that a privileged change
// does not rest only on what the identity provider says about how the
// person signed in (the amr claim). A person registers passkeys; before a
// privileged change they prove possession of one, and that proof is bound to
// the sign-in it was made in (the hash of the bearer token) and lasts as
// long as a fresh sign-in does (Config.PrivilegedFreshness).
//
// Registering the first passkey needs a fresh sign-in; every further one
// needs a passkey step-up, so a stolen session cannot add its own passkey.

const (
	kindPasskey         = "passkey"
	kindPasskeyCeremony = "passkey-ceremony"
	kindStepUp          = "passkey-stepup"
	ceremonyTTL         = 5 * time.Minute
)

// WebAuthnConfig names the relying party: the console's host and origins.
type WebAuthnConfig struct {
	RPID          string
	RPDisplayName string
	RPOrigins     []string
	// HardwareKeys is how many device-bound keys a person must have to
	// approve and release policy (see spareKey). Zero: no such rule.
	HardwareKeys int
	// Required: the identity provider's claim about how somebody signed in
	// is not enough for administrators' changes and emergency access.
	Required bool
	// Attestation: only keys whose maker vouches for them are hardware keys.
	// Nil takes the key's own word.
	Attestation *KeyAttestation
}

type passkeyUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u *passkeyUser) WebAuthnName() string                       { return u.name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type storedPasskey struct {
	Subject    string              `json:"subject"`
	Credential webauthn.Credential `json:"credential"`
	Created    time.Time           `json:"created"`
	LastUsed   time.Time           `json:"lastUsed,omitempty"`
	// Attested: a maker trusted when the key was registered vouched for it.
	Attested bool `json:"attested,omitempty"`
}

type stepUp struct {
	Subject    string    `json:"subject"`
	At         time.Time `json:"at"`
	Credential string    `json:"credential"`
}

func (s *Server) relyingParty() (*webauthn.WebAuthn, error) {
	w := s.Config.WebAuthn
	if w == nil || w.RPID == "" {
		return nil, fail(http.StatusNotFound, "passkeys_off", "passkeys are not configured")
	}
	name := w.RPDisplayName
	if name == "" {
		name = "STIT"
	}
	return webauthn.New(&webauthn.Config{RPID: w.RPID, RPDisplayName: name, RPOrigins: w.RPOrigins,
		Timeouts: webauthn.TimeoutsConfig{Login: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL}, Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTTL}}})
}

func tokenHash(r *http.Request) string {
	h := sha256.Sum256([]byte(authn.Bearer(r)))
	return hex.EncodeToString(h[:])
}

func passkeyPrefix(subject string) string { return subject + "/" }

// loadPasskeyUser reads the person's passkeys.
func loadPasskeyUser(tx store.Tx, tenant, subject string) (*passkeyUser, map[string]int64, error) {
	h := sha256.Sum256([]byte(tenant + "/" + subject))
	u := &passkeyUser{id: h[:], name: subject}
	versions := map[string]int64{}
	after := passkeyPrefix(subject)
	for {
		docs, err := tx.ListDocs(kindPasskey, after, 100)
		if err != nil {
			return nil, nil, err
		}
		for _, d := range docs {
			if !strings.HasPrefix(d.ID, passkeyPrefix(subject)) {
				return u, versions, nil
			}
			var p storedPasskey
			if err := json.Unmarshal(d.Body, &p); err != nil {
				return nil, nil, err
			}
			u.creds = append(u.creds, p.Credential)
			versions[d.ID] = d.Version
		}
		if len(docs) < 100 {
			return u, versions, nil
		}
		after = docs[len(docs)-1].ID
	}
}

func credKey(subject string, id []byte) string {
	return passkeyPrefix(subject) + base64.RawURLEncoding.EncodeToString(id)
}

// steppedUp reports whether this sign-in proved a passkey recently enough.
func (s *Server) steppedUp(c *reqCtx) bool {
	return s.steppedUpWith(c, s.Config.PrivilegedFreshness) != ""
}

// passkeysOnly: administrators' changes rest on STIT's own ceremony alone.
func (s *Server) passkeysOnly() bool { return s.Config.WebAuthn != nil && s.Config.WebAuthn.Required }

// steppedUpWith returns the passkey this sign-in proved within window. A key that has been
// removed since proves nothing any more.
func (s *Server) steppedUpWith(c *reqCtx, window time.Duration) (credential string) {
	_ = s.tx(c, func(tx store.Tx) error {
		credential = ""
		var su stepUp
		if _, err := tx.GetDoc(kindStepUp, tokenHash(c.r), &su); err != nil {
			return nil
		}
		if su.Subject != c.p.Subject || s.now().After(su.At.Add(window)) {
			return nil
		}
		var p storedPasskey
		if _, err := tx.GetDoc(kindPasskey, passkeyPrefix(su.Subject)+su.Credential, &p); err == nil {
			credential = su.Credential
		}
		return nil
	})
	return credential
}

func (s *Server) passkeyBeginRegistration(c *reqCtx) (*response, error) {
	rp, err := s.relyingParty()
	if err != nil {
		return nil, err
	}
	var user *passkeyUser
	if err := s.tx(c, func(tx store.Tx) error {
		var err error
		user, _, err = loadPasskeyUser(tx, c.p.Tenant, c.p.Subject)
		return err
	}); err != nil {
		return nil, err
	}
	switch {
	case len(user.creds) > 0 && !s.steppedUp(c):
		return nil, fail(http.StatusForbidden, "passkey_required", "adding a passkey needs a step-up with one you already have")
	case len(user.creds) == 0 && !c.p.Fresh(s.now(), s.Config.PrivilegedFreshness):
		return nil, fail(http.StatusForbidden, "fresh_authentication_required", "sign in again to register your first passkey")
	}
	var exclude []protocol.CredentialDescriptor
	for _, cr := range user.creds {
		exclude = append(exclude, cr.Descriptor())
	}
	conveyance := protocol.PreferNoAttestation
	if s.Config.WebAuthn.Attestation != nil {
		conveyance = protocol.PreferDirectAttestation
	}
	creation, session, err := rp.BeginRegistration(user, webauthn.WithExclusions(exclude), webauthn.WithConveyancePreference(conveyance),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired, ResidentKey: protocol.ResidentKeyRequirementPreferred}))
	if err != nil {
		return nil, err
	}
	if err := s.saveCeremony(c, "register", session); err != nil {
		return nil, err
	}
	return ok(creation)
}

func (s *Server) saveCeremony(c *reqCtx, kind string, session *webauthn.SessionData) error {
	id := c.p.Subject + "/" + kind
	return s.tx(c, func(tx store.Tx) error {
		var old webauthn.SessionData
		ver, err := tx.GetDoc(kindPasskeyCeremony, id, &old)
		if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
		} else if err != nil {
			return err
		}
		_, err = tx.PutDoc(kindPasskeyCeremony, id, session, ver)
		return err
	})
}

// takeCeremony returns the pending ceremony and removes it: a challenge is
// answered once.
func (s *Server) takeCeremony(tx store.Tx, subject, kind string) (*webauthn.SessionData, error) {
	var session webauthn.SessionData
	if _, err := tx.GetDoc(kindPasskeyCeremony, subject+"/"+kind, &session); errors.Is(err, store.ErrNotFound) {
		return nil, fail(http.StatusBadRequest, "ceremony_missing", "begin the ceremony first")
	} else if err != nil {
		return nil, err
	}
	if err := tx.DeleteDoc(kindPasskeyCeremony, subject+"/"+kind); err != nil {
		return nil, err
	}
	return &session, nil
}

func (s *Server) passkeyFinishRegistration(c *reqCtx) (*response, error) {
	rp, err := s.relyingParty()
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(c.body))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "passkey_invalid", "the registration response cannot be read")
	}
	var cred *webauthn.Credential
	var stored storedPasskey
	err = s.tx(c, func(tx store.Tx) error {
		session, err := s.takeCeremony(tx, c.p.Subject, "register")
		if err != nil {
			return err
		}
		user, _, err := loadPasskeyUser(tx, c.p.Tenant, c.p.Subject)
		if err != nil {
			return err
		}
		cred, err = rp.CreateCredential(user, *session, parsed)
		if err != nil {
			return fail(http.StatusForbidden, "passkey_invalid", "the registration was not accepted")
		}
		stored = storedPasskey{Subject: c.p.Subject, Credential: *cred, Created: s.now()}
		detail := map[string]any{"credential": stored.id(), "count": len(user.creds) + 1}
		if a := s.Config.WebAuthn.Attestation; a != nil {
			stored.Attested = a.vouched(parsed, cred, s.now())
			detail["attested"] = stored.Attested
		}
		if _, err := tx.PutDoc(kindPasskey, credKey(c.p.Subject, cred.ID), stored, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("passkey.register", "subject/"+c.p.Subject, "ok", "", detail))
	})
	if err != nil {
		return nil, auditRefusal(s, c, err, "passkey.register")
	}
	return created(map[string]any{"credential": stored.id(), "hardware": s.Config.WebAuthn.hardware(stored)})
}

func (s *Server) passkeyBeginAssertion(c *reqCtx) (*response, error) {
	rp, err := s.relyingParty()
	if err != nil {
		return nil, err
	}
	var user *passkeyUser
	if err := s.tx(c, func(tx store.Tx) error {
		var err error
		user, _, err = loadPasskeyUser(tx, c.p.Tenant, c.p.Subject)
		return err
	}); err != nil {
		return nil, err
	}
	if len(user.creds) == 0 {
		return nil, fail(http.StatusNotFound, "passkey_none", "register a passkey first")
	}
	assertion, session, err := rp.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	if err := s.saveCeremony(c, "assert", session); err != nil {
		return nil, err
	}
	return ok(assertion)
}

func (s *Server) passkeyFinishAssertion(c *reqCtx) (*response, error) {
	rp, err := s.relyingParty()
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(c.body))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "passkey_invalid", "the assertion cannot be read")
	}
	until := s.now().Add(s.Config.PrivilegedFreshness)
	err = s.tx(c, func(tx store.Tx) error {
		session, err := s.takeCeremony(tx, c.p.Subject, "assert")
		if err != nil {
			return err
		}
		user, versions, err := loadPasskeyUser(tx, c.p.Tenant, c.p.Subject)
		if err != nil {
			return err
		}
		cred, err := rp.ValidateLogin(user, *session, parsed)
		if err != nil {
			return fail(http.StatusForbidden, "passkey_invalid", "the assertion was not accepted")
		}
		// A counter that does not move forward is the sign of a cloned
		// authenticator.
		if cred.Authenticator.CloneWarning {
			return fail(http.StatusForbidden, "passkey_cloned", "the authenticator's counter went backwards")
		}
		key := credKey(c.p.Subject, cred.ID)
		var known storedPasskey
		if _, err := tx.GetDoc(kindPasskey, key, &known); err != nil {
			return err
		}
		known.Credential, known.LastUsed = *cred, s.now()
		if _, err := tx.PutDoc(kindPasskey, key, known, versions[key]); err != nil {
			return err
		}
		var old stepUp
		ver, err := tx.GetDoc(kindStepUp, tokenHash(c.r), &old)
		if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
		} else if err != nil {
			return err
		}
		if _, err := tx.PutDoc(kindStepUp, tokenHash(c.r), stepUp{Subject: c.p.Subject, At: s.now(), Credential: base64.RawURLEncoding.EncodeToString(cred.ID)}, ver); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("passkey.stepup", "subject/"+c.p.Subject, "ok", "", map[string]any{"credential": base64.RawURLEncoding.EncodeToString(cred.ID)}))
	})
	if err != nil {
		return nil, auditRefusal(s, c, err, "passkey.stepup")
	}
	return ok(map[string]any{"validUntil": until})
}

// auditRefusal records a refused ceremony step (a refusal is evidence too).
func auditRefusal(s *Server, c *reqCtx, err error, action string) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
		_ = s.tx(c, func(tx store.Tx) error {
			return tx.AppendAudit(c.audit(action, "subject/"+c.p.Subject, "deny", ae.Code, nil))
		})
	}
	return err
}
