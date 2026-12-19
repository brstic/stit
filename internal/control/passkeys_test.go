package control

import (
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"github.com/brstic/stit/internal/store"
)

// A privileged change rests on a passkey proved in this very sign-in, not
// only on what the identity provider claims about how the person signed in.
func TestPasskeyStepUpForPrivilegedChanges(t *testing.T) {
	h := NewHarness(store.NewMemory(), start)
	h.Server.Config.WebAuthn = &WebAuthnConfig{RPID: "console.stit.test", RPOrigins: []string{"https://console.stit.test"}}
	rp := virtualwebauthn.RelyingParty{ID: "console.stit.test", Name: "STIT", Origin: "https://console.stit.test"}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	revoke := func(token string) Result {
		return h.call(h.API, "POST", "/v1/subjects/mila/revoke", map[string]string{"reason": "test"}, Header("Authorization", "Bearer "+token))
	}
	as := func(token, path string, body any) Result {
		return h.call(h.API, "POST", path, body, Header("Authorization", "Bearer "+token))
	}
	// pera signed in with a password: not strong enough for a privileged
	// change, and a step-up needs a registered passkey first.
	want(t, revoke("token-pera"), 403, "strong_authentication_required")
	want(t, as("token-pera", "/v1/passkeys/stepup/begin", nil), 404, "passkey_none")

	// Registering the first passkey (a fresh sign-in is enough).
	begin := as("token-pera", "/v1/passkeys/register/begin", nil)
	want(t, begin, 200, "")
	opts, err := virtualwebauthn.ParseAttestationOptions(string(begin.Raw))
	if err != nil {
		t.Fatal(err)
	}
	attestation := virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *opts)
	want(t, as("token-pera", "/v1/passkeys/register/finish", attestation), 201, "")
	auth.AddCredential(cred)
	// The same response twice: the challenge was used up.
	want(t, as("token-pera", "/v1/passkeys/register/finish", attestation), 400, "ceremony_missing")

	stepUp := func(token string) (Result, string) {
		b := as(token, "/v1/passkeys/stepup/begin", nil)
		if b.Status != 200 {
			return b, ""
		}
		o, err := virtualwebauthn.ParseAssertionOptions(string(b.Raw))
		if err != nil {
			t.Fatal(err)
		}
		a := virtualwebauthn.CreateAssertionResponse(rp, auth, cred, *o)
		return as(token, "/v1/passkeys/stepup/finish", a), a
	}
	r, assertion := stepUp("token-pera")
	want(t, r, 200, "")
	want(t, revoke("token-pera"), 202, "")

	// The proof belongs to that sign-in: another session of the same
	// person has not proved anything.
	want(t, revoke("token-pera-2"), 403, "strong_authentication_required")
	// Nor can that session add a passkey of its own.
	want(t, as("token-pera-2", "/v1/passkeys/register/begin", nil), 403, "passkey_required")
	// An old assertion does not answer a new challenge.
	as("token-pera-2", "/v1/passkeys/stepup/begin", nil)
	want(t, as("token-pera-2", "/v1/passkeys/stepup/finish", assertion), 403, "passkey_invalid")
	want(t, revoke("token-pera-2"), 403, "strong_authentication_required")

	// The step-up lasts as long as a fresh sign-in.
	h.Advance(16 * time.Minute)
	want(t, revoke("token-pera"), 403, "strong_authentication_required")

	// A ceremony for another origin is refused.
	evil := virtualwebauthn.RelyingParty{ID: "console.stit.test", Name: "STIT", Origin: "https://evil.example"}
	b := as("token-pera", "/v1/passkeys/stepup/begin", nil)
	o, _ := virtualwebauthn.ParseAssertionOptions(string(b.Raw))
	want(t, as("token-pera", "/v1/passkeys/stepup/finish", virtualwebauthn.CreateAssertionResponse(evil, auth, cred, *o)), 403, "passkey_invalid")

	// Everything is on the record.
	ev := h.Do("ana", "GET", "/v1/audit?actionPrefix=passkey.&limit=20", nil)
	seen := map[string]int{}
	for _, e := range ev.Body["events"].([]any) {
		m := e.(map[string]any)
		seen[m["action"].(string)+"/"+m["outcome"].(string)]++
	}
	if seen["passkey.register/ok"] != 1 || seen["passkey.stepup/ok"] != 1 || seen["passkey.stepup/deny"] != 2 {
		t.Fatalf("audit: %v", seen)
	}
}
