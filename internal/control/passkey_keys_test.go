package control

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/store"
)

// keyring is a person with virtual authenticators.
type keyring struct {
	t     *testing.T
	h     *Harness
	token string
}

var consoleRP = virtualwebauthn.RelyingParty{ID: "console.stit.test", Name: "STIT", Origin: "https://console.stit.test"}

func (k keyring) do(method, path string, body any) Result {
	return k.h.call(k.h.API, method, path, body, Header("Authorization", "Bearer "+k.token))
}

type key struct {
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func (k key) id() string { return base64.RawURLEncoding.EncodeToString(k.cred.ID) }

func newKey(synced bool) key {
	a := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{BackupEligible: synced, BackupState: synced})
	c := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	a.AddCredential(c)
	return key{a, c}
}

func (k keyring) register(x key) Result {
	k.t.Helper()
	b := k.do("POST", "/v1/passkeys/register/begin", nil)
	if b.Status != 200 {
		return b
	}
	o, err := virtualwebauthn.ParseAttestationOptions(string(b.Raw))
	if err != nil {
		k.t.Fatal(err)
	}
	return k.do("POST", "/v1/passkeys/register/finish", virtualwebauthn.CreateAttestationResponse(consoleRP, x.auth, x.cred, *o))
}

func (k keyring) stepUp(x key) Result {
	k.t.Helper()
	b := k.do("POST", "/v1/passkeys/stepup/begin", nil)
	if b.Status != 200 {
		return b
	}
	o, err := virtualwebauthn.ParseAssertionOptions(string(b.Raw))
	if err != nil {
		k.t.Fatal(err)
	}
	return k.do("POST", "/v1/passkeys/stepup/finish", virtualwebauthn.CreateAssertionResponse(consoleRP, x.auth, x.cred, *o))
}

func withKeys(t *testing.T, hardware int) *Harness {
	h := NewHarness(store.NewMemory(), start)
	h.Server.Config.WebAuthn = &WebAuthnConfig{RPID: consoleRP.ID, RPOrigins: []string{consoleRP.Origin}, HardwareKeys: hardware}
	return h
}

// The spare key does what it is for: the person gets in with it and takes
// the lost one away, and whoever found the lost one gets nowhere.
func TestALostKeyIsReplacedWithTheSpare(t *testing.T) {
	h := withKeys(t, 0)
	pera := keyring{t, h, "token-pera"}
	finder := keyring{t, h, "token-pera-2"} // another sign-in of the same account
	first, spare := newKey(false), newKey(false)
	want(t, pera.register(first), 201, "")
	want(t, pera.register(spare), 403, "passkey_required")
	want(t, pera.stepUp(first), 200, "")
	want(t, pera.register(spare), 201, "")

	list := pera.do("GET", "/v1/passkeys", nil).Body["passkeys"].([]any)
	if len(list) != 2 {
		t.Fatalf("%d keys", len(list))
	}
	for _, x := range list {
		if m := x.(map[string]any); m["hardware"] != true || m["created"] == nil || (m["lastUsed"] != nil) != (m["id"] == first.id()) {
			t.Errorf("%v", m)
		}
	}

	// The finder has the key, even its PIN, and a stolen sign-in.
	want(t, finder.stepUp(first), 200, "")
	want(t, finder.do("DELETE", "/v1/passkeys/"+first.id(), nil), 403, "passkey_required")
	revoke := map[string]string{"reason": "test"}
	want(t, finder.do("POST", "/v1/subjects/mila/revoke", revoke), 202, "")

	want(t, pera.stepUp(spare), 200, "")
	want(t, pera.do("DELETE", "/v1/passkeys/"+first.id(), nil), 200, "")
	// What the lost key had proved ends with it, and it proves nothing new.
	want(t, finder.do("POST", "/v1/subjects/mila/revoke", revoke), 403, "strong_authentication_required")
	if r := finder.stepUp(first); r.Status == 200 {
		t.Error("a removed key still works")
	}
	want(t, pera.do("DELETE", "/v1/passkeys/"+first.id(), nil), 404, "passkey_unknown")
	want(t, pera.do("DELETE", "/v1/passkeys/"+spare.id(), nil), 403, "passkey_required") // never the one in hand
}

func TestSomebodyElseResetsLostKeys(t *testing.T) {
	h := withKeys(t, 0)
	pera := keyring{t, h, "token-pera"}
	want(t, pera.register(newKey(false)), 201, "")
	reset := "/v1/subjects/pera/passkeys/reset"
	why := map[string]string{"reason": "came to the office with an identity card"}
	want(t, h.Do("oto", "POST", reset, why), 403, "")
	want(t, h.Do("vera", "POST", reset, map[string]string{}), 400, "missing_reason")
	want(t, h.Do("vera", "POST", "/v1/subjects/vera/passkeys/reset", why), 403, "self_reset")
	want(t, h.Do("vera", "POST", reset, why), 200, "")
	want(t, h.Do("vera", "POST", reset, why), 404, "passkey_none")
	want(t, pera.do("POST", "/v1/passkeys/stepup/begin", nil), 404, "passkey_none")
	h.Tokens["token-pera"].AuthTime = h.Now().Add(-20 * time.Minute)
	want(t, pera.register(newKey(false)), 403, "fresh_authentication_required") // an old sign-in is not enough
}

func TestPolicyNeedsPeopleWithASpareKey(t *testing.T) {
	h := withKeys(t, 2)
	h.Server.Config.Soak = 0
	f := h.NewInstance(connector(1))
	f.Sync()
	number, hash, _ := h.Propose(examples.Workshop("target"))
	approve := func() Result { return h.Approve("vera", number, hash) }
	vera, oto := keyring{t, h, "token-vera"}, keyring{t, h, "token-oto"}
	want(t, approve(), 403, "spare_key_required")

	// One hardware key and one that lives in an account are not two.
	first := newKey(false)
	want(t, vera.register(first), 201, "")
	want(t, vera.stepUp(first), 200, "")
	want(t, vera.register(newKey(true)), 201, "")
	want(t, approve(), 403, "spare_key_required")
	want(t, vera.register(newKey(false)), 201, "")
	want(t, approve(), 201, "")

	release := func() Result {
		return h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash, "rollbackOf": 1})
	}
	// Saying that it is a rollback does not make it one.
	want(t, release(), 403, "spare_key_required")
	// What cannot wait does not.
	want(t, h.Do("oto", "POST", "/v1/subjects/mila/revoke", map[string]string{"reason": "test"}, h.WithProof("oto")), 202, "")

	k := newKey(false)
	want(t, oto.register(k), 201, "")
	want(t, oto.stepUp(k), 200, "")
	lost := newKey(false)
	want(t, oto.register(lost), 201, "")
	want(t, release(), 202, "")
	settle := func() {
		t.Helper()
		for range 4 {
			f.Sync()
			h.Server.Tick(context.Background(), "workshop", "production")
		}
	}
	settle()

	// With one key left: nothing new, but back to what was in force.
	number, hash, _ = h.Propose([]byte(strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 3000", 1)))
	want(t, approve(), 201, "")
	want(t, release(), 202, "")
	settle()
	want(t, oto.do("DELETE", "/v1/passkeys/"+lost.id(), nil), 200, "")
	number, hash, _ = h.Propose([]byte(strings.Replace(string(examples.Workshop("target")), "maxSessionSeconds: 3600", "maxSessionSeconds: 2400", 1)))
	want(t, approve(), 201, "")
	want(t, release(), 403, "spare_key_required")
	want(t, h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": 1, "rollbackOf": 2}), 202, "")
}

// With Required the provider's word is worth nothing for administrators:
// oto and hana sign in with a hardware key, and that is only a claim.
func TestTheProvidersClaimCanBeMadeNotEnough(t *testing.T) {
	h := withKeys(t, 0)
	revoke := map[string]string{"reason": "test"}
	want(t, h.Do("oto", "POST", "/v1/subjects/mila/revoke", revoke), 202, "")
	h.Server.Config.WebAuthn.Required = true
	want(t, h.Do("oto", "POST", "/v1/subjects/mila/revoke", revoke), 403, "strong_authentication_required")
	glass := func() Result {
		return h.Do("hana", "POST", "/v1/break-glass", map[string]any{"service": "admin-ssh", "reason": "nothing else works", "minutes": 5}, h.WithProof("hana"))
	}
	want(t, glass(), 403, "strong_authentication_required")
	if h.Do("oto", "GET", "/v1/me", nil).Body["strongAuth"] != false {
		t.Error("the console is told that the sign-in is strong")
	}
	// Ordinary people keep registering their devices.
	want(t, h.RegisterDevice("mila"), 401, "subject_revoked")
	want(t, h.RegisterDevice("luka"), 201, "")
	for _, name := range []string{"oto", "hana"} {
		k, x := keyring{t, h, "token-" + name}, newKey(false)
		want(t, k.register(x), 201, "")
		want(t, k.stepUp(x), 200, "")
	}
	want(t, h.Do("oto", "POST", "/v1/subjects/kosta/revoke", revoke), 202, "")
	if r := glass(); r.Code() == "strong_authentication_required" {
		t.Errorf("emergency access after the passkey: %s", r.Raw)
	}
	// For emergency access the proof is five minutes old at most.
	h.Advance(6 * time.Minute)
	want(t, glass(), 403, "strong_authentication_required")
	want(t, h.Do("oto", "POST", "/v1/subjects/kosta/revoke", revoke), 202, "")
}
