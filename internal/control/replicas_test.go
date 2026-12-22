package control

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/store"
)

// A revocation asked for at one replica reaches an instance that waits at
// another one at once, also after the connection the signals come over broke.
func TestARevocationReachesInstancesOfOtherReplicas(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL is not set")
	}
	pg, drop, err := store.TempDatabase(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer drop()
	a := NewHarness(pg, start)
	c := a.NewInstance(connector(1))
	c.Sync()
	if n, r := a.Release(examples.Workshop("target"), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	c.Sync()
	b := NewHarness(pg, a.Now())
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { b.Server.ListenToReplicas(ctx); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	hears := func() {
		t.Helper()
		// It starts deaf or not at all.
		time.Sleep(50 * time.Millisecond)
		for end := time.Now().Add(10 * time.Second); b.Server.deaf.Load(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("no signals")
			}
		}
	}
	poll := func() (<-chan Result, time.Time) {
		done := make(chan Result, 1)
		req := SyncRequest{Instance: c.ID.Name, Kind: c.ID.Role, Version: "1.0.0", Revision: c.State.Revision, BundleHash: c.State.Hash, RevocationEpoch: c.Epoch, Wait: 20}
		go func() { done <- b.AsPeer(c.ID, "POST", "/agent/v1/sync", req) }()
		time.Sleep(200 * time.Millisecond)
		return done, time.Now()
	}
	arrives := func(when string) {
		t.Helper()
		done, _ := poll()
		select {
		case r := <-done:
			t.Fatalf("%s: returned with nothing to say: %s", when, r.Raw)
		default:
		}
		asked := time.Now()
		want(t, a.Do("oto", "POST", "/v1/subjects/mallory/revoke", map[string]any{"reason": "test"}), 202, "")
		select {
		case r := <-done:
			var resp SyncResponse
			r.Into(&resp)
			if string(resp.Revocations) == "null" {
				t.Fatalf("%s: woken without a notice: %s", when, r.Raw)
			}
			t.Logf("%s: %v", when, time.Since(asked).Round(time.Millisecond))
			c.Sync()
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the instance at the other replica was not woken", when)
		}
	}
	hears()
	arrives("signals arrive")

	// The connection breaks. Whoever waits is let go to ask again.
	done, broke := poll()
	if tag, err := pg.Pool().Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'stit-signals'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("terminate: %v %v", tag, err)
	}
	select {
	case <-done:
		if d := time.Since(broke); d > 5*time.Second {
			t.Errorf("held for %v without signals", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("an instance is held although no signal can reach it")
	}
	hears()
	arrives("after it broke")
}
