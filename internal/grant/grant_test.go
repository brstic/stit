package grant

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/revocation"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

type fixture struct {
	issuer   *Issuer
	client   ed25519.PrivateKey
	verifier *Verifier
	now      time.Time
}

func newFixture() *fixture {
	f := &fixture{now: time.Unix(1797465600, 0)}
	ik := seedKey(1)
	f.client = seedKey(2)
	clock := func() time.Time { return f.now }
	f.issuer = &Issuer{ID: "stit://authz/eu-1", KeyID: "authz-2026-12", Key: ik, Clock: clock}
	f.verifier = &Verifier{
		Audience:    "connector:belgrade-dc",
		Trusted:     map[string]TrustedKey{"authz-2026-12": {Issuer: "stit://authz/eu-1", Key: ik.Public().(ed25519.PublicKey)}},
		Replay:      NewMemoryReplay(),
		Revocations: revocation.NewList(),
		Clock:       clock,
	}
	return f
}

func (f *fixture) claims() Claims {
	return Claims{
		Audience: "connector:belgrade-dc", Tenant: "workshop", Environment: "production",
		Subject: "user:mila", Service: "db-admin", Operation: "connect",
		PolicyRevision: 42, Session: "sess-1", ID: "grant-0001",
		Confirm: Confirm{JKT: jose.Thumbprint(f.client.Public().(ed25519.PublicKey))},
	}
}

func (f *fixture) issue(t *testing.T, mut func(*Claims), ttl time.Duration) string {
	t.Helper()
	c := f.claims()
	if mut != nil {
		mut(&c)
	}
	tok, _, err := f.issuer.Issue(c, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (f *fixture) prove(t *testing.T, g string) string {
	t.Helper()
	p, err := Prove(g, f.verifier.Audience, f.client, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func wantReason(t *testing.T, err error, r Reason) {
	t.Helper()
	if got := ReasonOf(err); got != r {
		t.Fatalf("reason = %q (%v), want %q", got, err, r)
	}
}

func TestVerifyHappyPathAndSingleUse(t *testing.T) {
	f := newFixture()
	g := f.issue(t, nil, 20*time.Second)
	c, err := f.verifier.Verify(context.Background(), g, f.prove(t, g), Expect{Service: "db-admin", Operation: "connect"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user:mila" || c.MaxUses != 1 {
		t.Fatalf("claims: %+v", c)
	}
	// The same grant with a brand new proof must still be refused: one use.
	_, err = f.verifier.Verify(context.Background(), g, f.prove(t, g), Expect{})
	wantReason(t, err, ReasonExhausted)
}

func TestProofReplay(t *testing.T) {
	f := newFixture()
	g := f.issue(t, func(c *Claims) { c.MaxUses = 5 }, 20*time.Second)
	p := f.prove(t, g)
	if _, err := f.verifier.Verify(context.Background(), g, p, Expect{}); err != nil {
		t.Fatal(err)
	}
	_, err := f.verifier.Verify(context.Background(), g, p, Expect{})
	wantReason(t, err, ReasonReplay)
}

func TestDenials(t *testing.T) {
	ctx := context.Background()
	t.Run("expired", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		f.now = f.now.Add(20 * time.Second)
		_, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{})
		wantReason(t, err, ReasonExpired)
	})
	t.Run("issued in the future", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		f.now = f.now.Add(-time.Minute)
		_, err := f.verifier.Inspect(g, Expect{})
		wantReason(t, err, ReasonNotYetValid)
	})
	t.Run("wrong audience", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, func(c *Claims) { c.Audience = "connector:other-site" }, 20*time.Second)
		_, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{})
		wantReason(t, err, ReasonAudience)
	})
	t.Run("scope mismatch", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		_, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{Service: "payroll-db"})
		wantReason(t, err, ReasonMismatch)
		_, err = f.verifier.Verify(ctx, g, f.prove(t, g), Expect{Tenant: "other-tenant"})
		wantReason(t, err, ReasonMismatch)
	})
	t.Run("tampered payload", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		parts := strings.Split(g, ".")
		payload, _ := jose.UnB64(parts[1])
		payload = bytes.Replace(payload, []byte("db-admin"), []byte("payrolls"), 1)
		forged := parts[0] + "." + jose.B64(payload) + "." + parts[2]
		_, err := f.verifier.Inspect(forged, Expect{})
		wantReason(t, err, ReasonSignature)
	})
	t.Run("unknown issuer key", func(t *testing.T) {
		f := newFixture()
		rogue := &Issuer{ID: "stit://authz/eu-1", KeyID: "rogue", Key: seedKey(9), Clock: f.issuer.Clock}
		g, _, _ := rogue.Issue(f.claims(), 20*time.Second)
		_, err := f.verifier.Inspect(g, Expect{})
		wantReason(t, err, ReasonUnknownIssuer)
	})
	t.Run("kid reused by another issuer name", func(t *testing.T) {
		f := newFixture()
		f.issuer.ID = "stit://authz/somewhere-else"
		g := f.issue(t, nil, 20*time.Second)
		_, err := f.verifier.Inspect(g, Expect{})
		wantReason(t, err, ReasonUnknownIssuer)
	})
	t.Run("alg none and wrong typ", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		parts := strings.Split(g, ".")
		none := jose.B64([]byte(`{"alg":"none","typ":"stit-grant+jwt","kid":"authz-2026-12"}`)) + "." + parts[1] + "." + parts[2]
		_, err := f.verifier.Inspect(none, Expect{})
		wantReason(t, err, ReasonMalformed)
		// A proof presented as a grant.
		_, err = f.verifier.Inspect(f.prove(t, g), Expect{})
		wantReason(t, err, ReasonMalformed)
		// Header smuggling a key URL.
		jku := jose.B64([]byte(`{"alg":"EdDSA","typ":"stit-grant+jwt","kid":"authz-2026-12","jku":"https://evil.example/keys"}`)) + "." + parts[1] + "." + parts[2]
		_, err = f.verifier.Inspect(jku, Expect{})
		wantReason(t, err, ReasonMalformed)
	})
	t.Run("proof missing", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		_, err := f.verifier.Verify(ctx, g, "", Expect{})
		wantReason(t, err, ReasonProofMissing)
	})
	t.Run("stolen grant, attacker key", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		p, _ := Prove(g, f.verifier.Audience, seedKey(7), f.now)
		_, err := f.verifier.Verify(ctx, g, p, Expect{})
		wantReason(t, err, ReasonProofKey)
	})
	t.Run("proof for another grant", func(t *testing.T) {
		f := newFixture()
		g1 := f.issue(t, nil, 20*time.Second)
		g2 := f.issue(t, func(c *Claims) { c.ID = "grant-0002" }, 20*time.Second)
		_, err := f.verifier.Verify(ctx, g1, f.prove(t, g2), Expect{})
		wantReason(t, err, ReasonProofInvalid)
	})
	t.Run("proof for another audience", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 20*time.Second)
		p, _ := Prove(g, "broker:orders", f.client, f.now)
		_, err := f.verifier.Verify(ctx, g, p, Expect{})
		wantReason(t, err, ReasonAudience)
	})
	t.Run("stale proof", func(t *testing.T) {
		f := newFixture()
		g := f.issue(t, nil, 5*time.Minute)
		p := f.prove(t, g)
		f.now = f.now.Add(31 * time.Second)
		_, err := f.verifier.Verify(ctx, g, p, Expect{})
		wantReason(t, err, ReasonProofStale)
	})
	t.Run("lifetime beyond platform maximum", func(t *testing.T) {
		f := newFixture()
		c := f.claims()
		c.Issuer, c.IssuedAt, c.Expires, c.MaxUses = f.issuer.ID, f.now.Unix(), f.now.Add(48*time.Hour).Unix(), 1
		payload, _ := json.Marshal(c)
		g, _ := jose.Sign(jose.Header{Typ: TypGrant, Kid: f.issuer.KeyID}, payload, f.issuer.Key)
		_, err := f.verifier.Inspect(g, Expect{})
		wantReason(t, err, ReasonLifetime)
	})
	t.Run("no replay store fails closed", func(t *testing.T) {
		f := newFixture()
		f.verifier.Replay = nil
		g := f.issue(t, nil, 20*time.Second)
		_, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{})
		wantReason(t, err, ReasonUnavailable)
	})
}

func TestRevocation(t *testing.T) {
	ctx := context.Background()
	f := newFixture()
	g := f.issue(t, func(c *Claims) { c.MaxUses = 10 }, time.Minute)
	child := f.issue(t, func(c *Claims) { c.ID = "child"; c.Session = "sess-child"; c.Parent = "sess-1"; c.MaxUses = 10 }, time.Minute)
	if _, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{}); err != nil {
		t.Fatal(err)
	}
	f.verifier.Revocations.Merge(revocation.Set{Epoch: 1, Sessions: []string{"sess-1"}})
	_, err := f.verifier.Verify(ctx, g, f.prove(t, g), Expect{})
	wantReason(t, err, ReasonRevoked)
	// Everything derived from the revoked session dies with it.
	_, err = f.verifier.Verify(ctx, child, f.prove(t, child), Expect{})
	wantReason(t, err, ReasonRevoked)

	f2 := newFixture()
	g2 := f2.issue(t, nil, time.Minute)
	f2.verifier.Revocations.Merge(revocation.Set{Epoch: 1, Subjects: map[string]int64{"workshop/user:mila": f2.now.Unix()}})
	_, err = f2.verifier.Inspect(g2, Expect{})
	wantReason(t, err, ReasonRevoked)
	f2.now = f2.now.Add(time.Second)
	g3 := f2.issue(t, func(c *Claims) { c.ID = "after-cutoff" }, time.Minute)
	if _, err := f2.verifier.Inspect(g3, Expect{}); err != nil {
		t.Fatalf("grant issued after the cut-off must work: %v", err)
	}
	f2.verifier.Revocations.Merge(revocation.Set{Epoch: 2, Keys: []string{"authz-2026-12"}})
	_, err = f2.verifier.Inspect(g3, Expect{})
	wantReason(t, err, ReasonRevoked)
}

// One grant raced by many goroutines yields exactly one success.
func TestConcurrentSingleUse(t *testing.T) {
	f := newFixture()
	g := f.issue(t, nil, 20*time.Second)
	const n = 64
	proofs := make([]string, n)
	for i := range proofs {
		proofs[i] = f.prove(t, g)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.verifier.Verify(context.Background(), g, proofs[i], Expect{}); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d uses succeeded, want exactly 1", ok)
	}
}

func TestIssueRequiresKeyBinding(t *testing.T) {
	f := newFixture()
	c := f.claims()
	c.Confirm.JKT = ""
	if _, _, err := f.issuer.Issue(c, time.Second); err == nil {
		t.Fatal("unbound grant issued")
	}
	if _, _, err := f.issuer.Issue(f.claims(), 24*time.Hour); err == nil {
		t.Fatal("ttl above the maximum accepted")
	}
}

// TestVectors pins the wire format for the Rust agent and the SDKs.
func TestVectors(t *testing.T) {
	f := newFixture()
	g := f.issue(t, func(c *Claims) {
		c.Resource = "order/o-1001"
		c.ParamsHash = "9f2c0a1b"
		c.Intent = "intent-0001"
		c.Limits = &Limits{MaxRows: 1, Fields: []string{"order_id", "status"}}
	}, 20*time.Second)
	proof, err := ProveWithID(g, f.verifier.Audience, f.client, f.now, "proof-0001")
	if err != nil {
		t.Fatal(err)
	}
	other := f.issue(t, func(c *Claims) { c.ID = "grant-0002" }, 20*time.Second)
	otherProof, _ := ProveWithID(other, f.verifier.Audience, f.client, f.now, "proof-0002")
	attackerProof, _ := ProveWithID(g, f.verifier.Audience, seedKey(7), f.now, "proof-0003")
	parts := strings.Split(g, ".")
	payload, _ := jose.UnB64(parts[1])
	tampered := parts[0] + "." + jose.B64(bytes.Replace(payload, []byte("db-admin"), []byte("payrolls"), 1)) + "." + parts[2]
	none := jose.B64([]byte(`{"alg":"none","typ":"stit-grant+jwt","kid":"authz-2026-12"}`)) + "." + parts[1] + "." + parts[2]

	type neg struct {
		Name     string `json:"name"`
		Grant    string `json:"grant"`
		Proof    string `json:"proof"`
		Now      int64  `json:"now"`
		Audience string `json:"audience"`
		Reason   Reason `json:"reason"`
	}
	now := f.now.Unix()
	aud := f.verifier.Audience
	vec := map[string]any{
		"issuer": map[string]any{
			"id": f.issuer.ID, "kid": f.issuer.KeyID,
			"publicKey": jose.B64(f.issuer.Key.Public().(ed25519.PublicKey)),
		},
		"clientSeedHex":    hex.EncodeToString(f.client.Seed()),
		"clientThumbprint": jose.Thumbprint(f.client.Public().(ed25519.PublicKey)),
		"audience":         aud,
		"now":              now,
		"grant":            g,
		"proof":            proof,
		"expect":           map[string]any{"tenant": "workshop", "service": "db-admin", "operation": "connect", "subject": "user:mila", "session": "sess-1", "jti": "grant-0001", "uses": 1, "exp": now + 20},
		"negative": []neg{
			{"expired", g, proof, now + 20, aud, ReasonExpired},
			{"wrong audience", g, proof, now, "connector:other-site", ReasonAudience},
			{"tampered payload", tampered, proof, now, aud, ReasonSignature},
			{"alg none", none, proof, now, aud, ReasonMalformed},
			{"proof for another grant", g, otherProof, now, aud, ReasonProofInvalid},
			{"attacker key", g, attackerProof, now, aud, ReasonProofKey},
			{"stale proof", g, proof, now + 19, aud, ReasonProofStale},
			{"missing proof", g, "", now, aud, ReasonProofMissing},
		},
	}
	// The vectors must be self consistent with this implementation.
	for _, n := range vec["negative"].([]neg) {
		v := *f.verifier
		v.Audience = n.Audience
		v.Replay = NewMemoryReplay()
		v.ProofMaxAge = 15 * time.Second
		v.Clock = func() time.Time { return time.Unix(n.Now, 0) }
		_, err := v.Verify(context.Background(), n.Grant, n.Proof, Expect{})
		if ReasonOf(err) != n.Reason {
			t.Fatalf("vector %q: got %v want %s", n.Name, err, n.Reason)
		}
	}
	vec["proofMaxAgeSeconds"] = 15
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("..", "..", "testdata", "vectors", "grant.json")
	if os.Getenv("STIT_UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("vectors missing (run with STIT_UPDATE_VECTORS=1): %v", err)
	}
	if string(got) != string(want) {
		t.Fatal("testdata/vectors/grant.json is stale; run with STIT_UPDATE_VECTORS=1")
	}
}
