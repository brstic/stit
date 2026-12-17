package revocation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
)

func TestListIsMonotonic(t *testing.T) {
	l := NewList()
	if !l.Merge(Set{Epoch: 2, Grants: []string{"g1"}, Sessions: []string{"s1"}, Subjects: map[string]int64{"t/u": 100}}) {
		t.Fatal("merge reported no change")
	}
	// Merging an older, smaller set must not remove anything.
	l.Merge(Set{Epoch: 1, Subjects: map[string]int64{"t/u": 50}})
	if l.Epoch() != 2 {
		t.Fatalf("epoch went backwards: %d", l.Epoch())
	}
	for _, s := range []Subject{
		{GrantID: "g1"}, {Session: "s1"}, {Parent: "s1"},
		{Tenant: "t", Subject: "u", IssuedAt: 100},
	} {
		if !l.Revoked(s) {
			t.Errorf("%+v should be revoked", s)
		}
	}
	for _, s := range []Subject{
		{GrantID: "g2", Session: "s2"}, {}, {Tenant: "t", Subject: "u", IssuedAt: 101}, {Tenant: "t", Subject: "v", IssuedAt: 1},
	} {
		if l.Revoked(s) {
			t.Errorf("%+v should not be revoked", s)
		}
	}
	snap := l.Snapshot()
	if snap.Epoch != 2 || len(snap.Grants) != 1 || len(snap.Sessions) != 1 || snap.Subjects["t/u"] != 100 {
		t.Fatalf("snapshot: %+v", snap)
	}
	if l.Merge(snap) {
		t.Fatal("re-merging own snapshot reported a change")
	}
}

func TestNotice(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32))
	root := dsse.TrustRoot{Threshold: 1, Keys: map[string]ed25519.PublicKey{"revocation-2026-12": key.Public().(ed25519.PublicKey)}}
	n := Notice{Tenant: "workshop", Environment: "production", IssuedAt: 1797465600, Set: Set{Epoch: 4, Sessions: []string{"sess-1"}, Grants: []string{"grant-0001"}}}
	e, err := SealNotice(n, "revocation-2026-12", key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenNotice(e, root, "workshop", "production")
	if err != nil || got.Set.Epoch != 4 {
		t.Fatalf("open: %v", err)
	}
	if _, err := OpenNotice(e, root, "other", "production"); err == nil {
		t.Fatal("notice for another tenant accepted")
	}
	rogue := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{98}, 32))
	bad, _ := SealNotice(n, "revocation-2026-12", rogue)
	if _, err := OpenNotice(bad, root, "workshop", "production"); err == nil {
		t.Fatal("forged notice accepted")
	}
	unknown, _ := SealNotice(n, "someone-else", rogue)
	if _, err := OpenNotice(unknown, root, "workshop", "production"); err == nil {
		t.Fatal("notice signed only by a stranger accepted")
	}

	vec := map[string]any{
		"trustRoot": map[string]any{"threshold": 1, "keys": map[string]string{"revocation-2026-12": jose.B64(key.Public().(ed25519.PublicKey))}},
		"tenant":    "workshop", "environment": "production",
		"notice": string(e.Marshal()), "forged": string(bad.Marshal()),
		"epoch": 4, "sessions": []string{"sess-1"}, "grants": []string{"grant-0001"},
	}
	want, _ := json.MarshalIndent(vec, "", "  ")
	want = append(want, '\n')
	path := filepath.Join("..", "..", "testdata", "vectors", "revocation.json")
	if os.Getenv("STIT_UPDATE_VECTORS") == "1" {
		os.WriteFile(path, want, 0o644)
	}
	if on, err := os.ReadFile(path); err != nil || string(on) != string(want) {
		t.Fatal("testdata/vectors/revocation.json is stale; run with STIT_UPDATE_VECTORS=1")
	}
}
