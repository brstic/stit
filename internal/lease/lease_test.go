package lease

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brstic/stit/internal/jose"
)

func TestLease(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, 32))
	keys := map[string]ed25519.PublicKey{"lease-2026-12": key.Public().(ed25519.PublicKey)}
	t0 := time.Unix(1797465600, 0)
	c := Claims{Issuer: "stit://control/eu-1", Instance: "connector-1", Tenant: "workshop", Environment: "production", Revision: 42, RevocationEpoch: 3}
	tok, err := Issue(c, 60*time.Second, t0, "lease-2026-12", key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(tok, keys, "workshop", "production", "connector-1", t0.Add(59*time.Second))
	if err != nil || got.Revision != 42 || got.RevocationEpoch != 3 {
		t.Fatalf("verify: %v %+v", err, got)
	}
	if _, err := Verify(tok, keys, "workshop", "production", "connector-1", t0.Add(60*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired lease: %v", err)
	}
	if _, err := Verify(tok, keys, "workshop", "production", "connector-2", t0); !errors.Is(err, ErrSubject) {
		t.Fatalf("lease for another instance: %v", err)
	}
	if _, err := Verify(tok, keys, "other", "production", "connector-1", t0); !errors.Is(err, ErrSubject) {
		t.Fatalf("lease for another tenant: %v", err)
	}
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{99}, 32))
	forged, _ := Issue(c, 60*time.Second, t0, "lease-2026-12", other)
	if _, err := Verify(forged, keys, "workshop", "production", "connector-1", t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("forged lease: %v", err)
	}
	if _, err := Verify(tok, keys, "workshop", "production", "connector-1", t0.Add(-time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("lease from the future: %v", err)
	}

	vec := map[string]any{
		"keys":   map[string]string{"lease-2026-12": jose.B64(key.Public().(ed25519.PublicKey))},
		"tenant": "workshop", "environment": "production", "instance": "connector-1",
		"lease": tok, "forged": forged, "issuedAt": t0.Unix(), "expires": t0.Unix() + 60,
		"revision": 42, "revocationEpoch": 3,
	}
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("..", "..", "testdata", "vectors", "lease.json")
	if os.Getenv("STIT_UPDATE_VECTORS") == "1" {
		os.WriteFile(path, want, 0o644)
	}
	if on, err := os.ReadFile(path); err != nil || string(on) != string(want) {
		t.Fatal("testdata/vectors/lease.json is stale; run with STIT_UPDATE_VECTORS=1")
	}
}
