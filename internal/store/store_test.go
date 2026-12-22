package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/revocation"
)

func uniq(prefix string) string {
	var b [6]byte
	rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

type factory struct {
	name string
	open func(t *testing.T) Store
}

func factories(t *testing.T) []factory {
	fs := []factory{{"memory", func(*testing.T) Store { return NewMemory() }}}
	if url := os.Getenv("STIT_TEST_DATABASE_URL"); url != "" {
		fs = append(fs, factory{"postgres", func(t *testing.T) Store { return openPG(t, url) }})
	} else {
		t.Log("STIT_TEST_DATABASE_URL not set: PostgreSQL conformance tests are skipped")
	}
	return fs
}

func openPG(t *testing.T, url string) *Postgres {
	t.Helper()
	ctx := context.Background()
	p, err := OpenPostgres(ctx, url)
	if err != nil {
		t.Fatalf("postgres: %v", err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func each(t *testing.T, fn func(t *testing.T, s Store)) {
	for _, f := range factories(t) {
		t.Run(f.name, func(t *testing.T) { fn(t, f.open(t)) })
	}
}

var ctx = context.Background()

func TestDocuments(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		type inst struct {
			Name string `json:"name"`
			Rev  int    `json:"rev"`
		}
		err := s.Tx(ctx, tenant, func(tx Tx) error {
			if v, err := tx.PutDoc("instance", "c-1", inst{"c-1", 1}, MustCreate); err != nil || v != 1 {
				t.Fatalf("create: %d %v", v, err)
			}
			if _, err := tx.PutDoc("instance", "c-1", inst{"c-1", 2}, MustCreate); !errors.Is(err, ErrConflict) {
				t.Fatalf("second create: %v", err)
			}
			if _, err := tx.PutDoc("instance", "c-1", inst{"c-1", 2}, 7); !errors.Is(err, ErrConflict) {
				t.Fatalf("stale version accepted: %v", err)
			}
			if v, err := tx.PutDoc("instance", "c-1", inst{"c-1", 2}, 1); err != nil || v != 2 {
				t.Fatalf("matching version: %d %v", v, err)
			}
			if v, err := tx.PutDoc("instance", "c-1", inst{"c-1", 3}, AnyVersion); err != nil || v != 3 {
				t.Fatalf("any version: %d %v", v, err)
			}
			tx.PutDoc("instance", "c-2", inst{"c-2", 1}, AnyVersion)
			tx.PutDoc("instance", "B-upper", inst{"B", 1}, AnyVersion)
			tx.PutDoc("other", "x", inst{"x", 1}, AnyVersion)
			var got inst
			if v, err := tx.GetDoc("instance", "c-1", &got); err != nil || v != 3 || got.Rev != 3 {
				t.Fatalf("get: %d %+v %v", v, got, err)
			}
			if _, err := tx.GetDoc("instance", "nope", nil); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing: %v", err)
			}
			list, err := tx.ListDocs("instance", "", 0)
			if err != nil || len(list) != 3 || list[0].ID != "B-upper" || list[1].ID != "c-1" || list[2].ID != "c-2" {
				t.Fatalf("list: %+v %v", list, err)
			}
			page, _ := tx.ListDocs("instance", "c-1", 10)
			if len(page) != 1 || page[0].ID != "c-2" {
				t.Fatalf("page: %+v", page)
			}
			if err := tx.DeleteDoc("instance", "c-2"); err != nil {
				t.Fatal(err)
			}
			if err := tx.DeleteDoc("instance", "c-2"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("double delete: %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Tx(ctx, "", func(Tx) error { return nil }); !errors.Is(err, ErrTenant) {
			t.Fatalf("empty tenant: %v", err)
		}
	})
}

// A failed transaction leaves no trace: not the document, not the audit
// record, not the outbox message.
func TestRollback(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		s.Tx(ctx, tenant, func(tx Tx) error {
			_, err := tx.PutDoc("k", "kept", map[string]int{"v": 1}, MustCreate)
			return err
		})
		boom := errors.New("boom")
		err := s.Tx(ctx, tenant, func(tx Tx) error {
			tx.PutDoc("k", "kept", map[string]int{"v": 2}, AnyVersion)
			tx.PutDoc("k", "new", map[string]int{"v": 1}, MustCreate)
			tx.DeleteDoc("k", "kept")
			tx.InsertRevision(&Revision{Environment: "production", Hash: "h1", Source: "s", Author: "a"})
			tx.AppendRevocation("production", revocation.Set{Sessions: []string{"s1"}})
			tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Action: "x", Outcome: "ok"})
			tx.Enqueue("topic", map[string]string{"a": "b"})
			return boom
		})
		if !errors.Is(err, boom) {
			t.Fatalf("tx error: %v", err)
		}
		s.Tx(ctx, tenant, func(tx Tx) error {
			var v map[string]int
			if ver, err := tx.GetDoc("k", "kept", &v); err != nil || ver != 1 || v["v"] != 1 {
				t.Fatalf("document changed by a rolled back tx: %d %v %v", ver, v, err)
			}
			if _, err := tx.GetDoc("k", "new", nil); !errors.Is(err, ErrNotFound) {
				t.Fatal("rolled back document exists")
			}
			if revs, _ := tx.ListRevisions("production", 0); len(revs) != 0 {
				t.Fatal("rolled back revision exists")
			}
			if set, _ := tx.Revocations("production"); set.Epoch != 0 || len(set.Sessions) != 0 {
				t.Fatalf("rolled back revocation exists: %+v", set)
			}
			if ev, _ := tx.ListAudit(AuditQuery{}); len(ev) != 0 {
				t.Fatal("rolled back audit event exists")
			}
			return nil
		})
		items, _ := s.Outbox(ctx, 0)
		for _, it := range items {
			if it.Tenant == tenant {
				t.Fatal("rolled back outbox message exists")
			}
		}
	})
}

func TestRevisionsAndApprovals(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		err := s.Tx(ctx, tenant, func(tx Tx) error {
			r1 := &Revision{Environment: "production", Hash: "sha256:aaa", Source: "kind: x", Author: "mila", Summary: "first"}
			if err := tx.InsertRevision(r1); err != nil || r1.Number != 1 {
				t.Fatalf("insert: %d %v", r1.Number, err)
			}
			r2 := &Revision{Environment: "production", Hash: "sha256:bbb", Source: "kind: y", Author: "ana"}
			if err := tx.InsertRevision(r2); err != nil || r2.Number != 2 {
				t.Fatalf("second: %d %v", r2.Number, err)
			}
			if err := tx.InsertRevision(&Revision{Environment: "production", Hash: "sha256:aaa", Source: "kind: x", Author: "mila"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("duplicate hash: %v", err)
			}
			if err := tx.InsertRevision(&Revision{Environment: "production", Number: 2, Hash: "sha256:ccc", Source: "s", Author: "mila"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("duplicate number: %v", err)
			}
			// Another environment numbers independently.
			rt := &Revision{Environment: "test", Hash: "sha256:aaa", Source: "kind: x", Author: "mila"}
			if err := tx.InsertRevision(rt); err != nil || rt.Number != 1 {
				t.Fatalf("test env: %d %v", rt.Number, err)
			}
			got, err := tx.GetRevision("production", "sha256:aaa")
			if err != nil || got.Author != "mila" || got.Number != 1 || got.Tenant != tenant || got.Summary != "first" {
				t.Fatalf("get: %+v %v", got, err)
			}
			if byNum, err := tx.GetRevisionNumber("production", 2); err != nil || byNum.Hash != "sha256:bbb" {
				t.Fatalf("by number: %+v %v", byNum, err)
			}
			if _, err := tx.GetRevision("production", "sha256:zzz"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing: %v", err)
			}
			list, _ := tx.ListRevisions("production", 0)
			if len(list) != 2 || list[0].Number != 2 {
				t.Fatalf("list: %+v", list)
			}

			// Two person rule.
			if err := tx.InsertApproval(Approval{Environment: "production", Hash: "sha256:aaa", Approver: "mila", Role: "security-reviewer"}); !errors.Is(err, ErrSelfApproval) {
				t.Fatalf("self approval: %v", err)
			}
			if err := tx.InsertApproval(Approval{Environment: "production", Hash: "sha256:aaa", Approver: "ana", Role: "security-reviewer", Comment: "ok"}); err != nil {
				t.Fatal(err)
			}
			if err := tx.InsertApproval(Approval{Environment: "production", Hash: "sha256:aaa", Approver: "ana", Role: "security-reviewer"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("double approval: %v", err)
			}
			// An approval cannot exist for a hash nobody published.
			if err := tx.InsertApproval(Approval{Environment: "production", Hash: "sha256:never", Approver: "ana", Role: "security-reviewer"}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("approval of unknown hash: %v", err)
			}
			// And it does not carry over to another hash.
			if as, _ := tx.ListApprovals("production", "sha256:bbb"); len(as) != 0 {
				t.Fatal("approval leaked to another revision")
			}
			as, _ := tx.ListApprovals("production", "sha256:aaa")
			if len(as) != 1 || as[0].Approver != "ana" || as[0].Comment != "ok" || as[0].At.IsZero() {
				t.Fatalf("approvals: %+v", as)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevocationsOnlyGrow(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		s.Tx(ctx, tenant, func(tx Tx) error {
			set, err := tx.AppendRevocation("production", revocation.Set{Sessions: []string{"s1"}, Grants: []string{"g1"}, Subjects: map[string]int64{"t/u": 100}, Workloads: map[string]int64{"w": 100}})
			if err != nil || set.Epoch != 1 {
				t.Fatalf("first: %+v %v", set, err)
			}
			set, err = tx.AppendRevocation("production", revocation.Set{Sessions: []string{"s1", "s2"}, Keys: []string{"k1"}, Subjects: map[string]int64{"t/u": 50}, Workloads: map[string]int64{"w": 50}})
			if err != nil || set.Epoch != 2 || len(set.Sessions) != 2 || len(set.Grants) != 1 || len(set.Keys) != 1 || set.Subjects["t/u"] != 100 || set.Workloads["w"] != 100 {
				t.Fatalf("second: %+v %v", set, err)
			}
			other, _ := tx.Revocations("test")
			if other.Epoch != 0 || len(other.Sessions) != 0 {
				t.Fatalf("environments share revocations: %+v", other)
			}
			return nil
		})
	})
}

func TestAuditChain(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		const n = 40
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				err := s.Tx(ctx, tenant, func(tx Tx) error {
					return tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Actor: "mila", Action: "session.revoke", Resource: "sess-1",
						Outcome: "ok", Detail: json.RawMessage(`{"n":` + string(rune('0'+i%10)) + `,"why":"incident"}`)})
				})
				if err != nil {
					t.Errorf("append: %v", err)
				}
			}(i)
		}
		wg.Wait()
		var events []AuditEvent
		s.Tx(ctx, tenant, func(tx Tx) error {
			events, _ = tx.ListAudit(AuditQuery{})
			return nil
		})
		if len(events) != n {
			t.Fatalf("%d events", len(events))
		}
		for i, e := range events {
			if e.Seq != int64(i+1) {
				t.Fatalf("sequence has a gap at %d: %d", i, e.Seq)
			}
		}
		if bad := VerifyChain(events); bad != -1 {
			t.Fatalf("chain broken at %d", bad)
		}
		// Any modification, removal or reordering is detected.
		tampered := append([]AuditEvent(nil), events...)
		tampered[5].Actor = "someone-else"
		if VerifyChain(tampered) != 5 {
			t.Fatal("modified event not detected")
		}
		skipped := append(append([]AuditEvent(nil), events[:7]...), events[8:]...)
		if VerifyChain(skipped) != 7 {
			t.Fatal("removed event not detected")
		}
		// Filters and cursor.
		s.Tx(ctx, tenant, func(tx Tx) error {
			tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "relay:zone-a", Action: "flow.deny", Outcome: "deny", Reason: "grant_expired"})
			denies, _ := tx.ListAudit(AuditQuery{Outcome: "deny"})
			if len(denies) != 1 || denies[0].Reason != "grant_expired" {
				t.Fatalf("filter: %+v", denies)
			}
			page, _ := tx.ListAudit(AuditQuery{AfterSeq: 38, Limit: 2})
			if len(page) != 2 || page[0].Seq != 39 {
				t.Fatalf("cursor: %+v", page)
			}
			dup := page[0].ID
			if err := tx.AppendAudit(&AuditEvent{ID: dup, Source: "control", Action: "x", Outcome: "ok"}); !errors.Is(err, ErrConflict) {
				t.Fatalf("duplicate event id: %v", err)
			}
			return nil
		})
	})
}

func TestOutbox(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		tenant := uniq("t")
		s.Tx(ctx, tenant, func(tx Tx) error {
			tx.Enqueue("siem", map[string]string{"event": "a"})
			return tx.Enqueue("siem", map[string]string{"event": "b"})
		})
		items, err := s.Outbox(ctx, 0)
		if err != nil {
			t.Fatal(err)
		}
		var mine []OutboxItem
		for _, it := range items {
			if it.Tenant == tenant {
				mine = append(mine, it)
			}
		}
		if len(mine) != 2 || mine[0].ID >= mine[1].ID || mine[0].Topic != "siem" {
			t.Fatalf("outbox: %+v", mine)
		}
		if err := s.OutboxDone(ctx, []int64{mine[0].ID}); err != nil {
			t.Fatal(err)
		}
		items, _ = s.Outbox(ctx, 0)
		left := 0
		for _, it := range items {
			if it.Tenant == tenant {
				left++
			}
		}
		if left != 1 {
			t.Fatalf("%d left", left)
		}
		s.OutboxDone(ctx, []int64{mine[1].ID})
	})
}

func TestIdempotency(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		k := IdemKey{Tenant: uniq("t"), Subject: "mila", Method: "POST /v1/releases", Key: "k-1"}
		st, _, err := s.IdempotencyBegin(ctx, k, "hash-a")
		if err != nil || st != IdemNew {
			t.Fatalf("first: %v %v", st, err)
		}
		if st, _, _ := s.IdempotencyBegin(ctx, k, "hash-a"); st != IdemInProgress {
			t.Fatalf("concurrent retry: %v", st)
		}
		if st, _, _ := s.IdempotencyBegin(ctx, k, "hash-b"); st != IdemMismatch {
			t.Fatalf("different body: %v", st)
		}
		if err := s.IdempotencyFinish(ctx, k, IdemRecord{Status: 202, Response: []byte(`{"id":"rel-1"}`)}); err != nil {
			t.Fatal(err)
		}
		st, rec, _ := s.IdempotencyBegin(ctx, k, "hash-a")
		if st != IdemReplay || rec.Status != 202 || string(rec.Response) != `{"id":"rel-1"}` {
			t.Fatalf("replay: %v %+v", st, rec)
		}
		if st, _, _ := s.IdempotencyBegin(ctx, k, "hash-b"); st != IdemMismatch {
			t.Fatalf("different body after completion: %v", st)
		}
		// The key is bound to subject and method: another subject starts fresh.
		k2 := k
		k2.Subject = "ana"
		if st, _, _ := s.IdempotencyBegin(ctx, k2, "hash-b"); st != IdemNew {
			t.Fatalf("other subject: %v", st)
		}
		k3 := k
		k3.Method = "POST /v1/sessions/x/revoke"
		if st, _, _ := s.IdempotencyBegin(ctx, k3, "hash-b"); st != IdemNew {
			t.Fatalf("other method: %v", st)
		}
	})
}

// Budgets are exact under concurrency, across every instance sharing the store.
func TestBudgetLedger(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		now := time.Unix(1797465600, 0)
		shared := uniq("s/reports")
		var ok int64
		var wg sync.WaitGroup
		for i := 0; i < 200; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				res, err := s.Reserve(ctx, now, []budget.Reservation{
					{Key: uniq("p/user"), Limit: 1000, Cost: 100, Window: time.Minute},
					{Key: shared, Limit: 3000, Cost: 100, Window: time.Minute},
				})
				if err != nil {
					t.Errorf("reserve: %v", err)
					return
				}
				if res.OK {
					atomic.AddInt64(&ok, 1)
				} else if res.Exceeded != shared {
					t.Errorf("exceeded %q", res.Exceeded)
				}
			}(i)
		}
		wg.Wait()
		if ok != 30 {
			t.Fatalf("%d reservations granted, ceiling is 30", ok)
		}
		if u, _ := s.Usage(ctx, now, shared, time.Minute); u != 3000 {
			t.Fatalf("usage %d", u)
		}
		// All or nothing: the principal key is not charged when the shared key is full.
		p := uniq("p/one")
		res, _ := s.Reserve(ctx, now, []budget.Reservation{{Key: p, Limit: 10, Cost: 1, Window: time.Minute}, {Key: shared, Limit: 3000, Cost: 1, Window: time.Minute}})
		if res.OK {
			t.Fatal("reservation fitted into a full budget")
		}
		if u, _ := s.Usage(ctx, now, p, time.Minute); u != 0 {
			t.Fatalf("principal charged for a refused reservation: %d", u)
		}
		// A cost above the limit never fits, even into an empty window.
		if res, _ := s.Reserve(ctx, now, []budget.Reservation{{Key: uniq("big"), Limit: 5, Cost: 6, Window: time.Minute}}); res.OK {
			t.Fatal("cost above limit granted")
		}
		// Next window is clean.
		if res, _ := s.Reserve(ctx, now.Add(time.Minute), []budget.Reservation{{Key: shared, Limit: 3000, Cost: 100, Window: time.Minute}}); !res.OK {
			t.Fatal("window did not reset")
		}
	})
}

// One single-use key raced from many goroutines is consumed exactly once.
func TestReplayStore(t *testing.T) {
	each(t, func(t *testing.T, s Store) {
		key := uniq("use")
		exp := time.Now().Add(time.Minute)
		var ok int64
		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, granted, err := s.Consume(ctx, key, 1, exp)
				if err != nil {
					t.Errorf("consume: %v", err)
				}
				if granted {
					atomic.AddInt64(&ok, 1)
				}
			}()
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("single-use key consumed %d times", ok)
		}
		multi := uniq("multi")
		for i := 1; i <= 3; i++ {
			if n, granted, _ := s.Consume(ctx, multi, 3, exp); !granted || n != i {
				t.Fatalf("use %d: %d %v", i, n, granted)
			}
		}
		// A later caller cannot raise the limit set by the first use.
		if _, granted, _ := s.Consume(ctx, multi, 100, exp); granted {
			t.Fatal("limit was raised by a later caller")
		}
	})
}

func revocationSet(sessions ...string) revocation.Set {
	return revocation.Set{Sessions: sessions}
}

// Ordinary work fills its share of the connections; urgent work still gets
// one, whatever the enforcement points report, and ordinary work is told to come back instead of waiting for ever.
func TestConnectionsAreKeptForUrgentWork(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL not set")
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	p := openPG(t, url+sep+"pool_max_conns=4")
	if n := p.KeepForUrgent(); n != 2 {
		t.Fatalf("%d of 4 connections kept", n)
	}
	// The first transaction of an organisation writes its row, and others
	// would wait for that one instead of holding a connection each.
	if err := p.Tx(ctx, "busy", func(Tx) error { return nil }); err != nil {
		t.Fatal(err)
	}
	release, started := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.Tx(ctx, "busy", func(Tx) error { started <- struct{}{}; <-release; return nil }); err != nil {
				t.Error(err)
			}
		}()
	}
	for range 2 {
		<-started
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := p.Tx(short, "busy", func(Tx) error { return nil }); err == nil {
		t.Error("ordinary work took the connection kept for urgent work")
	}
	// A report still gets in, and holds the last connection but one.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := p.Tx(Report(ctx), "busy", func(Tx) error { started <- struct{}{}; <-release; return nil }); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("ordinary work keeps the reports out")
	}
	flood, cancel1 := context.WithTimeout(Report(ctx), 200*time.Millisecond)
	defer cancel1()
	if err := p.Tx(flood, "busy", func(Tx) error { return nil }); err == nil {
		t.Error("reports took the connection kept for revocation")
	}
	urgent, cancel2 := context.WithTimeout(Urgent(ctx), 3*time.Second)
	defer cancel2()
	if err := p.Tx(urgent, "busy", func(Tx) error { return nil }); err != nil {
		t.Errorf("urgent work did not get through: %v", err)
	}
	if err := p.Tx(ctx, "busy", func(Tx) error { return nil }); !errors.Is(err, ErrBusy) {
		t.Errorf("a full store answered %v", err)
	}
	close(release)
	wg.Wait()
	if err := p.Tx(ctx, "busy", func(Tx) error { return nil }); err != nil {
		t.Errorf("after the rush: %v", err)
	}
}

// An organisation that fills the queue for the database keeps the others
// waiting for one of its transactions, not for all of them.
func TestOneOrganisationCannotFillTheQueueForTheDatabase(t *testing.T) {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL not set")
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	p := openPG(t, url+sep+"pool_max_conns=2")
	if n := p.KeepForUrgent(); n != 1 {
		t.Fatalf("%d of 2 connections kept", n)
	}
	const loud = 30
	var before, done atomic.Int64
	release, started := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		p.Tx(ctx, "loud", func(Tx) error { close(started); <-release; return nil })
	})
	<-started
	for range loud {
		wg.Go(func() {
			if err := p.Tx(ctx, "loud", func(Tx) error { time.Sleep(5 * time.Millisecond); done.Add(1); return nil }); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond) // all of them wait
	wg.Go(func() {
		if err := p.Tx(ctx, "quiet", func(Tx) error { before.Store(done.Load()); return nil }); err != nil {
			t.Error(err)
		}
	})
	// The same for a budget, which has no tenant but the one it is marked with.
	var budgetBefore atomic.Int64
	wg.Go(func() {
		if _, err := p.Usage(For(ctx, "third"), time.Now(), "k", time.Minute); err != nil {
			t.Error(err)
		}
		budgetBefore.Store(done.Load())
	})
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := before.Load(); n > 2 {
		t.Errorf("the quiet organisation waited for %d of %d transactions of the loud one", n, loud)
	}
	if n := budgetBefore.Load(); n > 4 {
		t.Errorf("a budget of the third organisation waited for %d of %d transactions", n, loud)
	}
}
