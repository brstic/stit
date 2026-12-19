package lab

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A connector that cannot reach the control plane works from offline
// packages an operator carries to the site: nothing before the first
// package, flows of non-critical services after it, a revocation that
// arrives with a later package ends what it covers, and critical services
// stay suspended because a package never carries a lease.
func TestT10OfflinePackagesStandInForTheControlLink(t *testing.T) {
	// Installed while the site had a link: the connector registered once.
	l, procs := startWith(t, Options{}, 1)
	procs[0].Stop()
	inbox := filepath.Join(t.TempDir(), "inbox")
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	// Restarted without a path to the control plane, with its state from
	// disk - which it may not use until fresher signed state arrives.
	p, err := l.StartConnector("connector-1", ConnectorOptions{Config: func(c map[string]any) {
		c["control"].(map[string]any)["url"] = "https://127.0.0.1:9"
		c["offline"] = map[string]any{"inbox": inbox, "maxAgeSeconds": 5}
	}})
	if err != nil {
		t.Fatal(err)
	}
	dumpOnFailure(t, p)
	time.Sleep(time.Second)
	s, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := l.Dial(0, "orders-broker", s); err == nil {
		c.Close()
		t.Fatal("a flow opened before any confirmed state")
	}

	// The connector registered once (at installation); the operator now
	// fetches a package for it and carries it over.
	drop := func(name string) {
		t.Helper()
		r := l.H.Do("oto", "POST", "/v1/instances/connector-1/offline-package", nil, l.H.WithProof("oto"))
		if r.Status != 200 {
			t.Fatalf("offline package: %d %s", r.Status, r.Raw)
		}
		raw, _ := json.Marshal(r.Body)
		if err := os.WriteFile(filepath.Join(inbox, name+".stit-offline.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	drop("first")
	if !Wait(15*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(inbox, "first.stit-offline.json.applied"))
		return err == nil
	}) {
		entries, _ := os.ReadDir(inbox)
		t.Fatalf("the package was not applied: %v", entries)
	}
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	flow, err := l.Dial(0, "orders-broker", s)
	if err != nil {
		t.Fatalf("a flow after the offline package: %v", err)
	}
	if err := echo(flow, "hello"); err != nil {
		t.Fatal(err)
	}
	// No lease came with the package: the critical database stays closed.
	db, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := l.Dial(0, "orders-db", db); err == nil {
		c.Close()
		t.Fatal("a critical service opened without a lease")
	}

	// The session is revoked centrally; the next package carries it there.
	if r := l.H.Do("oto", "POST", "/v1/sessions/"+s.ID+"/revoke", map[string]string{"reason": "offline test"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	drop("second")
	if _, ok := ended(flow, 15*time.Second); !ok {
		t.Fatal("the revocation carried by the package did not end the flow")
	}

	// A package carried for longer than the site allows is refused: its
	// revocation list may be missing what happened meanwhile.
	old := l.H.Do("oto", "POST", "/v1/instances/connector-1/offline-package", nil, l.H.WithProof("oto"))
	time.Sleep(7 * time.Second)
	rawOld, _ := json.Marshal(old.Body)
	os.WriteFile(filepath.Join(inbox, "stale.stit-offline.json"), rawOld, 0o600)
	if !Wait(15*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(inbox, "stale.stit-offline.json.rejected"))
		return err == nil
	}) {
		t.Fatal("a stale package was not rejected")
	}

	// A package for another instance is refused and stays visible as such.
	r := l.H.Do("oto", "POST", "/v1/instances/connector-1/offline-package", nil, l.H.WithProof("oto"))
	r.Body["instance"] = "connector-9"
	raw, _ := json.Marshal(r.Body)
	os.WriteFile(filepath.Join(inbox, "wrong.stit-offline.json"), raw, 0o600)
	if !Wait(15*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(inbox, "wrong.stit-offline.json.rejected"))
		return err == nil
	}) {
		t.Fatal("a package for another instance was not rejected")
	}
}
