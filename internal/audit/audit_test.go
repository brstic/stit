package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/store"
)

func key(b byte) ed25519.PrivateKey {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = b
	}
	return ed25519.NewKeyFromSeed(seed)
}

func chain(t *testing.T, st store.Store, tenant string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		err := st.Tx(context.Background(), tenant, func(tx store.Tx) error {
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "mila", Action: "policy.release", Outcome: "ok", Time: time.Unix(1797500000+int64(i), 0)})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func export(t *testing.T, st store.Store, tenant string) []store.AuditEvent {
	t.Helper()
	var evs []store.AuditEvent
	st.Tx(context.Background(), tenant, func(tx store.Tx) error {
		var err error
		evs, err = tx.ListAudit(store.AuditQuery{})
		return err
	})
	return evs
}

func TestCheckpointsDetectRewriteAndTruncation(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	k := key(7)
	root := dsse.TrustRoot{Keys: map[string]ed25519.PublicKey{"audit-1": k.Public().(ed25519.PublicKey)}, Threshold: 1}
	anchor := &FileAnchor{Dir: filepath.Join(t.TempDir(), "anchor")}
	cp := &Checkpointer{Store: st, Anchor: anchor, KeyID: "audit-1", Key: k}

	if c, err := cp.Run(ctx, "workshop"); err != nil || c != nil {
		t.Fatalf("empty chain: %v %v", c, err)
	}
	chain(t, st, "workshop", 5)
	c, err := cp.Run(ctx, "workshop")
	if err != nil || c.Seq != 5 {
		t.Fatalf("checkpoint: %+v %v", c, err)
	}
	chain(t, st, "workshop", 3)
	cp.Run(ctx, "workshop")
	cps, _ := anchor.List(ctx, "workshop")
	evs := export(t, st, "workshop")
	if r := Verify(evs, cps, root, "workshop"); !r.OK || r.Events != 8 || r.Checkpoints != 2 {
		t.Fatalf("clean trail: %+v", r)
	}

	// An insider with full control of the table rewrites one event and
	// recomputes every hash after it: the chain is consistent again.
	forged := append([]store.AuditEvent{}, evs...)
	forged[2].Actor = "nobody"
	for i := 2; i < len(forged); i++ {
		if i > 0 {
			forged[i].PrevHash = forged[i-1].Hash
		}
		forged[i].Hash = forged[i].ChainHash()
	}
	if store.VerifyChain(forged) != -1 {
		t.Fatal("test setup: the forged chain should be internally consistent")
	}
	if r := Verify(forged, cps, root, "workshop"); r.OK || !strings.Contains(r.Problem, "rewritten") {
		t.Fatalf("rewrite not detected: %+v", r)
	}
	// Deleting the tail is detected too.
	if r := Verify(evs[:6], cps, root, "workshop"); r.OK || !strings.Contains(r.Problem, "truncated") {
		t.Fatalf("truncation not detected: %+v", r)
	}
	if r := Verify(evs[1:], cps, root, "workshop"); r.OK {
		t.Fatal("missing head not detected")
	}
	// Checkpoints signed by anybody else, or of another tenant, do not count.
	other, _ := Seal(Checkpoint{Tenant: "workshop", Seq: 8, Hash: evs[7].Hash}, "audit-1", key(9))
	if r := Verify(evs, [][]byte{other}, root, "workshop"); r.OK {
		t.Fatal("checkpoint with a foreign signature accepted")
	}
	foreign, _ := Seal(Checkpoint{Tenant: "rival", Seq: 8, Hash: evs[7].Hash}, "audit-1", k)
	if r := Verify(evs, [][]byte{foreign}, root, "workshop"); r.OK {
		t.Fatal("checkpoint of another tenant accepted")
	}
	if _, err := anchor.List(ctx, "../etc"); err == nil {
		t.Fatal("path traversal in tenant name")
	}
}

func TestQueueFailsClosedWhenFull(t *testing.T) {
	q, _ := NewQueue(3, "", nil)
	for i := 0; i < 3; i++ {
		if _, err := q.Record(Event{Type: "flow.open"}); err != nil {
			t.Fatal(err)
		}
	}
	// The pipeline is down and the queue is full: a privileged action cannot
	// be recorded, so it must not happen.
	if _, err := q.Record(Event{Type: "policy.activate"}); !errors.Is(err, ErrFull) {
		t.Fatalf("full queue accepted an event: %v", err)
	}
	// Routine events are dropped, and the loss is counted.
	for i := 0; i < 4; i++ {
		if q.RecordOrCount(Event{Type: "flow.close"}) {
			t.Fatal("routine event stored in a full queue")
		}
	}
	if s := q.Stats(); s.Queued != 3 || s.Dropped != 4 || s.LastSeq != 3 {
		t.Fatalf("stats: %+v", s)
	}
	// The pipeline comes back.
	var received []Event
	err := q.Drain(context.Background(), 2, func(_ context.Context, evs []Event) (int64, error) {
		received = append(received, evs...)
		return evs[len(evs)-1].Seq, nil
	})
	if err != nil || len(received) != 3 || q.Stats().Queued != 0 {
		t.Fatalf("drain: %v %d", err, len(received))
	}
	e, err := q.Record(Event{Type: "policy.activate"})
	if err != nil || e.Seq != 4 || e.Detail["eventsLostBefore"] != int64(4) {
		t.Fatalf("the loss is not on the record: %+v %v", e, err)
	}
	if q.Stats().Dropped != 0 {
		t.Fatal("drop counter not reset after being reported")
	}
	// A failing receiver leaves everything queued.
	q.Record(Event{Type: "x"})
	if err := q.Drain(context.Background(), 10, func(context.Context, []Event) (int64, error) { return 0, errors.New("down") }); err == nil || q.Stats().Queued != 2 {
		t.Fatal("events lost on a failed send")
	}
}

func TestQueuePersistenceIsEncryptedAndGapFree(t *testing.T) {
	dir := t.TempDir()
	k := make([]byte, 32)
	q, err := NewQueue(10, dir, k)
	if err != nil {
		t.Fatal(err)
	}
	q.Record(Event{Type: "flow.open", Subject: "mila-the-dba", Service: "orders-db"})
	q.Record(Event{Type: "flow.close", Subject: "mila-the-dba"})
	q.Ack(1)
	raw, _ := os.ReadFile(filepath.Join(dir, "audit-queue.bin"))
	if strings.Contains(string(raw), "mila-the-dba") || strings.Contains(string(raw), "orders-db") {
		t.Fatal("queue file is readable")
	}
	// Restart: the pending event and the counter survive.
	q2, err := NewQueue(10, dir, k)
	if err != nil {
		t.Fatal(err)
	}
	if p := q2.Pending(0); len(p) != 1 || p[0].Seq != 2 {
		t.Fatalf("pending after restart: %+v", p)
	}
	if e, _ := q2.Record(Event{Type: "x"}); e.Seq != 3 {
		t.Fatalf("sequence restarted at %d", e.Seq)
	}
	// A wrong key or a damaged file is an error, not an empty queue.
	wrong := make([]byte, 32)
	wrong[0] = 1
	if _, err := NewQueue(10, dir, wrong); err == nil {
		t.Fatal("queue opened with the wrong key")
	}
	raw[len(raw)-1] ^= 1
	os.WriteFile(filepath.Join(dir, "audit-queue.bin"), raw, 0o600)
	if _, err := NewQueue(10, dir, k); err == nil {
		t.Fatal("damaged queue file accepted")
	}
	_ = seqBytes(1)
}

func TestTrackerSeesGapsAndDuplicates(t *testing.T) {
	var tr Tracker
	ev := func(seqs ...int64) []Event {
		var out []Event
		for _, s := range seqs {
			out = append(out, Event{Seq: s})
		}
		return out
	}
	fresh, dup, gap := tr.Accept(ev(1, 2, 3))
	if len(fresh) != 3 || dup != 0 || gap != nil || tr.Contiguous != 3 {
		t.Fatalf("%v %d %v", fresh, dup, gap)
	}
	// A retransmission after a lost acknowledgement.
	fresh, dup, gap = tr.Accept(ev(2, 3, 4))
	if len(fresh) != 1 || dup != 2 || gap != nil {
		t.Fatalf("duplicates: %v %d %v", fresh, dup, gap)
	}
	// Events 5..7 never arrive.
	fresh, _, gap = tr.Accept(ev(8, 9))
	if gap == nil || gap.From != 5 || gap.To != 7 || len(fresh) != 2 || tr.Contiguous != 9 {
		t.Fatalf("gap: %+v", gap)
	}
	if _, _, gap = tr.Accept(ev(10)); gap != nil {
		t.Fatal("the same gap reported twice")
	}
}
