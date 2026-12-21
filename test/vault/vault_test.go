// Package vault checks the control plane's keys against a real HashiCorp
// Vault transit engine. It runs when STIT_VAULT_ADDR and STIT_VAULT_TOKEN
// name a Vault (CI: a dev-mode server).
package vault

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/lease"
	"github.com/brstic/stit/internal/run"
)

func call(t *testing.T, addr, token, method, path string, body any) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, addr+path, bytes.NewReader(raw))
	req.Header.Set("X-Vault-Token", token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestControlPlaneKeysInVault(t *testing.T) {
	addr, token := os.Getenv("STIT_VAULT_ADDR"), os.Getenv("STIT_VAULT_TOKEN")
	if addr == "" || token == "" {
		t.Skip("set STIT_VAULT_ADDR and STIT_VAULT_TOKEN to run against Vault")
	}
	mount := "stit-transit-" + time.Now().Format("150405")
	if s := call(t, addr, token, "POST", "/v1/sys/mounts/"+mount, map[string]string{"type": "transit"}); s/100 != 2 {
		t.Fatalf("enable transit: %d", s)
	}
	names := map[string]string{}
	for _, p := range []string{keys.Grant, keys.Lease, keys.Revocation, keys.Bundle, keys.Audit} {
		names[p] = "stit-" + p
		if s := call(t, addr, token, "POST", "/v1/"+mount+"/keys/stit-"+p, map[string]string{"type": "ed25519"}); s/100 != 2 {
			t.Fatalf("create key %s: %d", p, s)
		}
	}
	k, err := run.LoadControlKeys("", &config.Vault{Address: addr, Mount: mount, Keys: names, Token: token}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []*keys.Key{k.Grant, k.Lease, k.Revocation, k.Bundle, k.Audit} {
		if key.Private != nil || key.Remote == nil {
			t.Fatalf("%s is not kept in vault", key.Purpose)
		}
	}
	// A signed policy bundle envelope.
	env := dsse.New("application/vnd.stit.bundle.v1+json", []byte(`{"revision":1}`))
	if err := env.Sign(k.Bundle.ID, k.Bundle.Signer()); err != nil {
		t.Fatal(err)
	}
	payload, _ := jose.UnB64(env.Payload)
	sig, _ := jose.UnB64(env.Signatures[0].Sig)
	if !ed25519.Verify(k.Bundle.Public(), dsse.PAE(env.PayloadType, payload), sig) {
		t.Fatal("the bundle signature made by vault does not verify")
	}
	// A lease, verified by the real verifier.
	now := time.Now()
	tok, err := lease.Issue(lease.Claims{Issuer: "stit-control", Instance: "spiffe://stit.test/x", Tenant: "workshop", Environment: "production"}, 30*time.Second, now, k.Lease.ID, k.Lease.Signer())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tok, ".") {
		t.Fatalf("lease: %q", tok)
	}
	parsed, err := jose.Parse(tok, lease.Typ)
	if err != nil {
		t.Fatal(err)
	}
	input := strings.Join(strings.Split(tok, ".")[:2], ".")
	if !ed25519.Verify(k.Lease.Public(), []byte(input), parsed.Signature) {
		t.Fatal("the lease signature made by vault does not verify")
	}
	// Rotation in vault is noticed instead of publishing unverifiable
	// signatures.
	if s := call(t, addr, token, "POST", "/v1/"+mount+"/keys/stit-grant/rotate", nil); s/100 != 2 {
		t.Fatalf("rotate: %d", s)
	}
	if _, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: "x"}, []byte(`{}`), k.Grant.Signer()); err == nil {
		t.Fatal("a signature from a rotated vault key was accepted")
	}
}
