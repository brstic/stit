package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/store"
)

// A trail whose oldest part went under the retention rules still verifies
// without the control plane, and a change in the rest still shows.
func TestOfflineVerificationAfterRetention(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustRun(t, nil, "keys", "generate", "--dir", dir, "--trust-domain", "stit.test")
	k, err := keys.Load(filepath.Join(dir, "control"), "audit")
	if err != nil {
		t.Fatal(err)
	}
	tenant := fmt.Sprintf("offline%d", time.Now().UnixNano())
	anchor := &audit.FileAnchor{Dir: filepath.Join(dir, "anchor")}
	write := func(at time.Time) *audit.Checkpoint {
		pg.Clock = func() time.Time { return at }
		if err := pg.Tx(ctx, tenant, func(tx store.Tx) error {
			for range 3 {
				if err := tx.AppendAudit(&store.AuditEvent{Source: "test", Actor: "mila", Action: "thing.done", Outcome: "ok"}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		c, err := (&audit.Checkpointer{Store: pg, Anchor: anchor, KeyID: k.ID, Key: k.Signer()}).Run(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	old := write(time.Now().Add(-60 * 24 * time.Hour))
	write(time.Now())
	if err := pg.Tx(ctx, tenant, func(tx store.Tx) error {
		n, err := tx.PruneAudit(old.Seq, old.Hash, time.Now().Add(-40*24*time.Hour))
		if err == nil && n != 3 {
			err = fmt.Errorf("%d events deleted", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	args := []string{"audit", "verify", "--offline", "--database-url", url, "--trust", filepath.Join(dir, "trust.json"), "--tenant", tenant, "--anchor-dir"}
	if code, out, errb := run(t, nil, append(args, anchor.Dir)...); code != 0 || !strings.Contains(out, "2 checkpoints") {
		t.Errorf("exit %d: %s%s", code, out, errb)
	}
	// Without the checkpoints nothing vouches for what was deleted.
	if code, out, _ := run(t, nil, append(args, filepath.Join(dir, "nothing"))...); code == 0 {
		t.Errorf("verified without a checkpoint: %s", out)
	}
}
