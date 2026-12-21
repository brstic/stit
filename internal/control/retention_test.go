package control

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/store"
)

// Old audit events are deleted only up to an anchored checkpoint; the trail
// still verifies afterwards, newer events stay, and the database itself
// refuses to delete anything else.
func TestAuditRetentionKeepsTheTrailVerifiable(t *testing.T) {
	t.Run("memory", func(t *testing.T) { retention(t, store.NewMemory()) })
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("STIT_TEST_DATABASE_URL")
		if url == "" {
			t.Skip("STIT_TEST_DATABASE_URL is not set")
		}
		pg, drop, err := store.TempDatabase(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		defer drop()
		retention(t, pg)
	})
}

type discard struct{}

func (discard) Send(context.Context, []store.AuditEvent) error { return nil }

func retention(t *testing.T, st store.Store) {
	ctx := context.Background()
	// The database enforces its own 30-day floor against the real clock,
	// so the story starts 90 days ago.
	h := NewHarness(st, time.Now().Add(-90*24*time.Hour).Truncate(time.Second))
	if pg, ok := st.(*store.Postgres); ok {
		pg.Clock = h.Now
	}
	verify := func() map[string]any {
		r := h.Do("ana", "GET", "/v1/audit/verify", nil)
		want(t, r, 200, "")
		return r.Body["result"].(map[string]any)
	}
	add := func(n int) {
		for i := 0; i < n; i++ {
			h.Store.Tx(ctx, "workshop", func(tx store.Tx) error {
				return tx.AppendAudit(&store.AuditEvent{Source: "test", Actor: "test", Action: "test.event", Outcome: "ok"})
			})
		}
	}
	add(10)
	if _, err := h.Server.Checkpoint(ctx, "workshop"); err != nil { // anchors sequence 10
		t.Fatal(err)
	}
	add(5)
	h.Advance(50 * 24 * time.Hour) // the first 15 are 50 days old
	add(4)
	if _, err := h.Server.Checkpoint(ctx, "workshop"); err != nil { // anchors 19
		t.Fatal(err)
	}
	if res := verify(); res["ok"] != true {
		t.Fatalf("before: %v", res)
	}

	// Below the floor nothing happens.
	if _, err := h.Server.PruneAudit(ctx, "workshop", 10*24*time.Hour); err == nil {
		t.Fatal("a 10-day retention was accepted")
	}
	// What the SIEM has not taken is not deleted, however old.
	h.Server.Config.AuditExport = true
	if n, err := h.Server.PruneAudit(ctx, "workshop", 30*24*time.Hour); err != nil || n != 0 {
		t.Fatalf("pruned %d events the SIEM does not have, %v", n, err)
	}
	exp := &audit.Exporter{Store: h.Store, Clock: h.Now, Sink: discard{}}
	if n, err := exp.Run(ctx, "workshop"); err != nil || n < 19 {
		t.Fatalf("exported %d, %v", n, err)
	}
	// 30 days: the newest anchored checkpoint among old events is 10.
	n, err := h.Server.PruneAudit(ctx, "workshop", 30*24*time.Hour)
	if err != nil || n != 10 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	res := verify()
	if res["ok"] != true || res["prunedThrough"] != float64(10) {
		t.Fatalf("after: %v", res)
	}
	ev := h.Do("ana", "GET", "/v1/audit?action=audit.pruned", nil)
	if len(ev.Body["events"].([]any)) != 1 {
		t.Fatalf("the pruning is not on the record: %s", ev.Raw)
	}
	// Running again deletes nothing more: no newer anchored checkpoint is
	// old enough.
	if n, err := h.Server.PruneAudit(ctx, "workshop", 30*24*time.Hour); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}
	// New events continue the chain from the boundary.
	add(2)
	if res := verify(); res["ok"] != true {
		t.Fatalf("after new events: %v", res)
	}

	// Deleting a young event, or one not behind a boundary, is refused by
	// the store whoever asks.
	err = h.Store.Tx(ctx, "workshop", func(tx store.Tx) error {
		evs, _ := tx.ListAudit(store.AuditQuery{Descending: true, Limit: 1})
		_, err := tx.PruneAudit(evs[0].Seq, evs[0].Hash, h.Now())
		return err
	})
	if !errors.Is(err, store.ErrPruneTooRecent) {
		t.Fatalf("a young event was deleted: %v", err)
	}
}
