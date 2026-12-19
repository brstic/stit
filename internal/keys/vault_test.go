package keys

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
)

// transit is a stand-in for Vault's transit engine with real Ed25519 keys.
type transit struct {
	mu       sync.Mutex
	versions map[string][]ed25519.PrivateKey
	typ      map[string]string
	token    string
	signs    int
}

func (tr *transit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != tr.token {
		w.WriteHeader(403)
		io.WriteString(w, `{"errors":["permission denied"]}`)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/transit/"), "/")
	if len(parts) != 2 {
		w.WriteHeader(404)
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	vs, ok := tr.versions[parts[1]]
	if !ok {
		w.WriteHeader(404)
		io.WriteString(w, `{"errors":["no such key"]}`)
		return
	}
	switch {
	case r.Method == "GET" && parts[0] == "keys":
		keys := map[string]any{}
		for i, k := range vs {
			keys[strconv.Itoa(i+1)] = map[string]any{"public_key": base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": tr.typ[parts[1]], "latest_version": len(vs), "keys": keys}})
	case r.Method == "POST" && parts[0] == "sign":
		var in struct{ Input string }
		json.NewDecoder(r.Body).Decode(&in)
		msg, _ := base64.StdEncoding.DecodeString(in.Input)
		tr.signs++
		sig := ed25519.Sign(vs[len(vs)-1], msg)
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": "vault:v" + strconv.Itoa(len(vs)) + ":" + base64.StdEncoding.EncodeToString(sig)}})
	default:
		w.WriteHeader(405)
	}
}

func newTransit(t *testing.T) (*transit, *httptest.Server) {
	tr := &transit{versions: map[string][]ed25519.PrivateKey{}, typ: map[string]string{}, token: "s.test"}
	for _, n := range []string{"stit-bundle", "stit-grant"} {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		tr.versions[n], tr.typ[n] = []ed25519.PrivateKey{k}, "ed25519"
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	tr.versions["rsa-key"], tr.typ["rsa-key"] = []ed25519.PrivateKey{k}, "rsa-2048"
	srv := httptest.NewServer(tr)
	t.Cleanup(srv.Close)
	return tr, srv
}

func TestKeysInVaultSignLikeKeysInFiles(t *testing.T) {
	tr, srv := newTransit(t)
	ctx := context.Background()
	bundle, err := FromVault(ctx, &VaultTransit{Address: srv.URL, Name: "stit-bundle", Token: "s.test"}, Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Private != nil || !strings.HasPrefix(bundle.ID, "bundle-") {
		t.Fatalf("key: %+v", bundle)
	}
	// The same id a file key with this public key would get.
	if bundle.ID != Bundle+"-"+jose.Thumbprint(bundle.Public())[:10] {
		t.Fatalf("id %s", bundle.ID)
	}
	// A DSSE envelope (policy bundles, revocation notices).
	env := dsse.New("application/vnd.stit.test+json", []byte(`{"x":1}`))
	if err := env.Sign(bundle.ID, bundle.Signer()); err != nil {
		t.Fatal(err)
	}
	payload, _ := jose.UnB64(env.Payload)
	sig, _ := jose.UnB64(env.Signatures[0].Sig)
	if !ed25519.Verify(bundle.Public(), dsse.PAE(env.PayloadType, payload), sig) {
		t.Fatal("the envelope signature does not verify")
	}
	// A compact JWS (grants, leases, approvals).
	grant, err := FromVault(ctx, &VaultTransit{Address: srv.URL, Name: "stit-grant", Token: "s.test"}, Grant)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: "test", Kid: grant.ID}, []byte(`{"sub":"mila"}`), grant.Signer())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jose.Parse(tok, "test")
	if err != nil || !ed25519.Verify(grant.Public(), []byte(strings.Join(strings.Split(tok, ".")[:2], ".")), parsed.Signature) {
		t.Fatalf("the token does not verify: %v", err)
	}
	if tr.signs != 2 {
		t.Fatalf("%d signatures were made in vault", tr.signs)
	}
}

func TestVaultKeysThatCannotBeUsedAreRefused(t *testing.T) {
	tr, srv := newTransit(t)
	ctx := context.Background()
	if _, err := FromVault(ctx, &VaultTransit{Address: srv.URL, Name: "rsa-key", Token: "s.test"}, Grant); err == nil || !strings.Contains(err.Error(), "not ed25519") {
		t.Fatalf("an RSA key was accepted: %v", err)
	}
	if _, err := FromVault(ctx, &VaultTransit{Address: srv.URL, Name: "stit-grant", Token: "wrong"}, Grant); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a wrong token was accepted: %v", err)
	}
	k, err := FromVault(ctx, &VaultTransit{Address: srv.URL, Name: "stit-grant", Token: "s.test"}, Grant)
	if err != nil {
		t.Fatal(err)
	}
	// Somebody rotates the key in Vault: the process would now publish
	// signatures nobody can verify against the trust file it was given.
	_, newer, _ := ed25519.GenerateKey(rand.Reader)
	tr.mu.Lock()
	tr.versions["stit-grant"] = append(tr.versions["stit-grant"], newer)
	tr.mu.Unlock()
	if _, err := jose.Sign(jose.Header{Alg: jose.AlgEdDSA, Typ: "test"}, []byte(`{}`), k.Signer()); err == nil || !strings.Contains(err.Error(), "rotated") {
		t.Fatalf("a signature by a rotated key was used: %v", err)
	}
}
