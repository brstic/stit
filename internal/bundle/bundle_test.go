package bundle

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/revocation"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

var (
	sigA, sigB, sigC = seedKey(11), seedKey(12), seedKey(13)
	t0               = time.Unix(1797465600, 0)
)

func root() TrustRoot {
	return TrustRoot{Threshold: 2, Keys: map[string]ed25519.PublicKey{
		"policy-signer-a": sigA.Public().(ed25519.PublicKey),
		"policy-signer-b": sigB.Public().(ed25519.PublicKey),
	}}
}

func verifier(now *time.Time) *Verifier {
	return &Verifier{
		Root: root(), Tenant: "workshop", Environment: "production",
		Targets: []string{"all", "site:belgrade-dc"}, AgentVersion: "0.4.2",
		Clock: func() time.Time { return *now },
	}
}

func manifest(rev int64) Manifest {
	return Manifest{
		Tenant: "workshop", Environment: "production", Revision: rev, Target: "site:belgrade-dc",
		MinAgentVersion: "0.4.0", CreatedAt: t0.Unix(), NotBefore: t0.Unix(), NotAfter: t0.Add(15 * time.Minute).Unix(),
		Content:     json.RawMessage(`{"services":[{"name":"db-admin","destination":"10.0.4.12:5432"}]}`),
		Revocations: revocation.Set{Epoch: 3, Sessions: []string{"sess-9"}},
	}
}

func sealed(t *testing.T, m Manifest, keys ...struct {
	id  string
	key ed25519.PrivateKey
}) *Envelope {
	t.Helper()
	e, err := Seal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if err := e.Sign(k.id, k.key); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

type sk = struct {
	id  string
	key ed25519.PrivateKey
}

var both = []sk{{"policy-signer-a", sigA}, {"policy-signer-b", sigB}}

func TestVerifyAndApply(t *testing.T) {
	now := t0
	v := verifier(&now)
	e := sealed(t, manifest(42), both...)
	dir := Dir{Path: t.TempDir()}
	m, st, ack := Apply(v, dir, "connector-1", e.Marshal(), State{Revision: 41, RevocationEpoch: 3})
	if m == nil || ack.Status != "active" || st.Revision != 42 || ack.Hash != e.Hash() {
		t.Fatalf("apply failed: %+v", ack)
	}
	loaded, err := dir.Load()
	if err != nil || loaded.Hash() != e.Hash() {
		t.Fatalf("active bundle not persisted: %v", err)
	}
	// Re-applying the same revision is refused (monotonic).
	_, st2, ack2 := Apply(v, dir, "connector-1", e.Marshal(), st)
	if ack2.Status != "rejected" || ack2.Reason != ReasonStale || st2 != st {
		t.Fatalf("replayed bundle: %+v", ack2)
	}
}

func TestRejections(t *testing.T) {
	cur := State{Revision: 41, RevocationEpoch: 3}
	cases := []struct {
		name string
		make func(t *testing.T, now *time.Time, v *Verifier) *Envelope
		want Reason
	}{
		{"single signer below threshold", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(42), both[0])
		}, ReasonThreshold},
		{"unsigned", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(42))
		}, ReasonThreshold},
		{"stranger signatures do not count", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(42), both[0], sk{"policy-signer-c", sigC})
		}, ReasonThreshold},
		{"trusted kid, wrong key", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(42), both[0], sk{"policy-signer-b", sigC})
		}, ReasonSignature},
		{"payload swapped after signing", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			e := sealed(t, manifest(42), both...)
			other, _ := Seal(manifest(43))
			e.Payload = other.Payload
			return e
		}, ReasonSignature},
		{"older revision", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(40), both...)
		}, ReasonStale},
		{"same revision", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			return sealed(t, manifest(41), both...)
		}, ReasonStale},
		{"expired", func(t *testing.T, now *time.Time, _ *Verifier) *Envelope {
			*now = t0.Add(15 * time.Minute)
			return sealed(t, manifest(42), both...)
		}, ReasonExpired},
		{"not yet active", func(t *testing.T, now *time.Time, _ *Verifier) *Envelope {
			*now = t0.Add(-time.Second)
			return sealed(t, manifest(42), both...)
		}, ReasonNotYet},
		{"agent too old", func(t *testing.T, _ *time.Time, v *Verifier) *Envelope {
			v.AgentVersion = "0.3.9"
			return sealed(t, manifest(42), both...)
		}, ReasonAgentTooOld},
		{"another tenant", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			m := manifest(42)
			m.Tenant = "other"
			return sealed(t, m, both...)
		}, ReasonTenant},
		{"another target group", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			m := manifest(42)
			m.Target = "site:novi-sad"
			return sealed(t, m, both...)
		}, ReasonTarget},
		{"revocation list regressed", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			m := manifest(42)
			m.Revocations = revocation.Set{Epoch: 2}
			return sealed(t, m, both...)
		}, ReasonRevocations},
		{"content does not match hash", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			m := manifest(42)
			m.SchemaVersion = SchemaVersion
			m.ContentHash = "sha256:" + "00"
			payload, _ := json.Marshal(m)
			e := dsse.New(PayloadType, payload)
			e.Sign("policy-signer-a", sigA)
			e.Sign("policy-signer-b", sigB)
			return e
		}, ReasonHash},
		{"unknown manifest field", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			e := dsse.New(PayloadType, []byte(`{"schemaVersion":1,"surprise":true}`))
			e.Sign("policy-signer-a", sigA)
			e.Sign("policy-signer-b", sigB)
			return e
		}, ReasonMalformed},
		{"future schema", func(t *testing.T, _ *time.Time, _ *Verifier) *Envelope {
			m := manifest(42)
			m.SchemaVersion = 2
			m.ContentHash, _ = ContentHash(m.Content)
			payload, _ := json.Marshal(m)
			e := dsse.New(PayloadType, payload)
			e.Sign("policy-signer-a", sigA)
			e.Sign("policy-signer-b", sigB)
			return e
		}, ReasonSchema},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			now := t0
			v := verifier(&now)
			e := c.make(t, &now, v)
			dir := Dir{Path: t.TempDir()}
			m, st, ack := Apply(v, dir, "connector-1", e.Marshal(), cur)
			if m != nil || ack.Status != "rejected" || ack.Reason != c.want {
				t.Fatalf("ack = %+v, want %s", ack, c.want)
			}
			if st != cur {
				t.Fatal("state changed on rejection")
			}
			if active, _ := dir.Load(); active != nil {
				t.Fatal("rejected bundle was activated")
			}
		})
	}
}

// A rollback is a higher revision carrying older content and the current
// revocation list.
func TestRollbackKeepsRevocations(t *testing.T) {
	now := t0
	v := verifier(&now)
	cur := State{Revision: 43, RevocationEpoch: 5}
	rb := manifest(44)
	rb.RollbackOf = 43
	rb.Revocations = revocation.Set{Epoch: 5, Sessions: []string{"sess-9"}, Keys: []string{"authz-2026-11"}}
	if _, err := v.Verify(sealed(t, rb, both...), cur); err != nil {
		t.Fatalf("legitimate rollback refused: %v", err)
	}
	bad := manifest(44)
	bad.RollbackOf = 43 // old content *and* the old revocation list
	if _, err := v.Verify(sealed(t, bad, both...), cur); ReasonOf(err) != ReasonRevocations {
		t.Fatalf("rollback that forgets revocations accepted: %v", err)
	}
}

func TestStillValid(t *testing.T) {
	now := t0
	v := verifier(&now)
	m, err := v.Verify(sealed(t, manifest(42), both...), State{})
	if err != nil {
		t.Fatal(err)
	}
	if !v.StillValid(m) {
		t.Fatal("fresh bundle reported invalid")
	}
	now = t0.Add(16 * time.Minute)
	if v.StillValid(m) {
		t.Fatal("expired bundle still valid")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"0.4.2", "0.4.0", 1}, {"0.4.0", "0.4.0", 0}, {"0.3.9", "0.4.0", -1}, {"v1.0.0-rc1", "1.0.0", 0}, {"1.2", "1.2.1", -1}, {"junk", "0.0.1", -1}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVectors(t *testing.T) {
	good := sealed(t, manifest(42), both...)
	single := sealed(t, manifest(42), both[0])
	wrongKey := sealed(t, manifest(42), both[0], sk{"policy-signer-b", sigC})
	old := sealed(t, manifest(41), both...)
	regress := manifest(42)
	regress.Revocations = revocation.Set{Epoch: 2}
	type neg struct {
		Name     string `json:"name"`
		Envelope string `json:"envelope"`
		Now      int64  `json:"now"`
		Reason   Reason `json:"reason"`
	}
	vec := map[string]any{
		"trustRoot": map[string]any{"threshold": 2, "keys": map[string]string{
			"policy-signer-a": jose.B64(sigA.Public().(ed25519.PublicKey)),
			"policy-signer-b": jose.B64(sigB.Public().(ed25519.PublicKey)),
		}},
		"tenant": "workshop", "environment": "production",
		"targets": []string{"all", "site:belgrade-dc"}, "agentVersion": "0.4.2",
		"current":  State{Revision: 41, RevocationEpoch: 3},
		"now":      t0.Unix(),
		"envelope": string(good.Marshal()),
		"hash":     good.Hash(),
		"revision": 42,
		"negative": []neg{
			{"below threshold", string(single.Marshal()), t0.Unix(), ReasonThreshold},
			{"wrong key for trusted kid", string(wrongKey.Marshal()), t0.Unix(), ReasonSignature},
			{"stale revision", string(old.Marshal()), t0.Unix(), ReasonStale},
			{"expired", string(good.Marshal()), t0.Add(15 * time.Minute).Unix(), ReasonExpired},
			{"revocation regression", string(sealed(t, regress, both...).Marshal()), t0.Unix(), ReasonRevocations},
		},
	}
	for _, n := range vec["negative"].([]neg) {
		now := time.Unix(n.Now, 0)
		e, _ := Parse([]byte(n.Envelope))
		if _, err := verifier(&now).Verify(e, State{Revision: 41, RevocationEpoch: 3}); ReasonOf(err) != n.Reason {
			t.Fatalf("vector %q: %v", n.Name, err)
		}
	}
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("..", "..", "testdata", "vectors", "bundle.json")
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
		t.Fatal("testdata/vectors/bundle.json is stale; run with STIT_UPDATE_VECTORS=1")
	}
}
