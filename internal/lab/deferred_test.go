package lab

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/store"
)

// spend empties the budget of the current minute for one person.
func (b *Business) spend(t *testing.T, user string) {
	t.Helper()
	for {
		r, err := b.OrdersData.Reserve(context.Background(), b.H.Now(), []budget.Reservation{{Key: "op/p/" + Tenant + "/orders-api/" + user, Limit: 10, Cost: 1, Window: time.Minute}})
		if err != nil {
			t.Fatal(err)
		}
		if !r.OK {
			return
		}
	}
}

func (b *Business) order(t *testing.T, id string) {
	t.Helper()
	if err := b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
		return broker.SeedOrder(tx, broker.Order{OrderID: id, Owner: "c-77", Status: "paid", Total: 50000, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true})
	}); err != nil {
		t.Fatal(err)
	}
}

func (b *Business) runDeferred(t *testing.T, replica int) (int, int) {
	t.Helper()
	done, dropped, err := broker.RunDeferred(context.Background(), b.Orders[replica], Tenant)
	if err != nil {
		t.Fatal(err)
	}
	return done, dropped
}

// accepted asks for a refund that has to wait and returns until when.
func (b *Business) accepted(t *testing.T, o Op) int64 {
	t.Helper()
	r := b.Do(o)
	var body struct {
		Result   any `json:"result"`
		Deferred *struct {
			Until int64 `json:"until"`
		} `json:"deferred"`
	}
	json.Unmarshal(r.Raw, &body)
	if r.Status != 202 || body.Deferred == nil || body.Result != nil {
		t.Fatalf("%s: %d %s", o.ResourceID, r.Status, r.Raw)
	}
	return body.Deferred.Until
}

func TestAnOperationWaitsForItsBudget(t *testing.T) {
	stores := map[string]func(*testing.T) store.Store{"memory": func(*testing.T) store.Store { return store.NewMemory() }}
	if url := os.Getenv("STIT_TEST_DATABASE_URL"); url != "" {
		stores["postgres"] = func(t *testing.T) store.Store {
			pg, drop, err := store.TempDatabase(context.Background(), url)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(drop)
			return pg
		}
	}
	for name, open := range stores {
		t.Run(name, func(t *testing.T) {
			b := business(t, BusinessOptions{OrdersData: open(t), CacheTTL: time.Minute})
			for i := range 5 {
				b.order(t, fmt.Sprintf("o-d%d", i))
			}
			b.spend(t, "sava")
			until := b.accepted(t, refund("sava", "o-d0", 50000, "d0"))
			if want := b.H.Now().Add(15 * time.Minute).Unix(); until != want {
				t.Errorf("waits until %d, not %d", until, want)
			}
			// The same request again is the same place in the queue.
			if again := b.accepted(t, refund("sava", "o-d0", 50000, "d0")); again != until {
				t.Errorf("asked again: %d, was %d", again, until)
			}
			if r := b.Do(refund("sava", "o-d0", 40000, "d0")); r.Status != 409 || r.Code != "outcome_conflict" {
				t.Errorf("another amount under the same intent: %d %s", r.Status, r.Raw)
			}
			for i := 1; i < 5; i++ {
				b.accepted(t, refund("sava", fmt.Sprintf("o-d%d", i), 50000, fmt.Sprintf("d%d", i)))
			}
			if done, dropped := b.runDeferred(t, 0); done+dropped != 0 {
				t.Fatalf("before the budget is back: %d done, %d dropped", done, dropped)
			}
			if n, _ := b.refunds(t); n != 0 {
				t.Fatalf("%d refunds while waiting", n)
			}
			b.H.Advance(time.Minute)
			b.Sync()
			// Three replicas work off one queue at the same moment.
			var wg sync.WaitGroup
			for i := range 3 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, dropped, err := broker.RunDeferred(context.Background(), b.Orders[i], Tenant); err != nil || dropped != 0 {
						t.Errorf("replica %d: %d dropped, %v", i, dropped, err)
					}
				}()
			}
			wg.Wait()
			if n, total := b.refunds(t); n != 5 || total != 5*50000 {
				t.Fatalf("%d refunds totalling %d", n, total)
			}
			// Whoever asks learns the outcome, with the budget empty again.
			b.spend(t, "sava")
			r := b.Do(refund("sava", "o-d3", 50000, "d3"))
			if r.Status != 200 || r.Row()["status"] != "refunded" {
				t.Fatalf("the outcome: %d %s", r.Status, r.Raw)
			}
			if done, dropped := b.runDeferred(t, 1); done+dropped != 0 {
				t.Fatalf("the queue is not empty: %d %d", done, dropped)
			}
		})
	}
}

// What was true when the operation was accepted is not taken for granted
// when its turn comes.
func TestADeferredOperationIsDecidedAgain(t *testing.T) {
	left := func(b *Business) (n int) {
		b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
			docs, err := tx.ListDocs(broker.KindDeferred, "", 100)
			n = len(docs)
			return err
		})
		return n
	}
	for name, c := range map[string]struct {
		between func(t *testing.T, b *Business)
		dropped int
	}{
		"the person was revoked": {func(t *testing.T, b *Business) {
			if r := b.H.Do("oto", "POST", "/v1/subjects/sava/revoke", map[string]string{"reason": "account taken over"}, b.H.WithProof("oto")); r.Status != 202 {
				t.Fatalf("revoke: %d %s", r.Status, r.Raw)
			}
			b.H.Advance(time.Minute)
			b.Sync()
		}, 1},
		"the order changed": {func(t *testing.T, b *Business) {
			b.OrdersData.Tx(context.Background(), Tenant, func(tx store.Tx) error {
				return broker.SeedOrder(tx, broker.Order{OrderID: "o-w", Owner: "c-77", Status: "refunded", Total: 50000, Currency: "RSD", Paid: true, Refunded: true, RecipientConfirmed: true})
			})
			b.H.Advance(time.Minute)
			b.Sync()
		}, 1},
		"its time is over": {func(t *testing.T, b *Business) {
			b.H.Advance(15 * time.Minute)
			b.Sync()
		}, 1},
		// Nothing was heard from the control plane: the operation stays
		// where it is, because a revocation could be on its way.
		"no contact with the control plane": {func(t *testing.T, b *Business) {
			b.H.Advance(5 * time.Minute)
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			b := business(t, BusinessOptions{CacheTTL: time.Hour})
			b.order(t, "o-w")
			b.spend(t, "sava")
			b.accepted(t, refund("sava", "o-w", 50000, "w"))
			c.between(t, b)
			if done, dropped := b.runDeferred(t, 0); done != 0 || dropped != c.dropped {
				t.Errorf("%d done, %d dropped", done, dropped)
			}
			if n, _ := b.refunds(t); n != 0 {
				t.Errorf("%d refunds", n)
			}
			if n := left(b); n != 1-c.dropped {
				t.Errorf("%d operations still wait", n)
			}
		})
	}
}

// The queue is no way around the budget, and not everything may wait.
func TestTheQueueIsBounded(t *testing.T) {
	b := business(t, BusinessOptions{})
	b.spend(t, "sava")
	waiting, refused := 0, 0
	for i := range 14 {
		id := fmt.Sprintf("o-q%02d", i)
		b.order(t, id)
		switch r := b.Do(refund("sava", id, 50000, "q-"+id)); {
		case r.Status == 202:
			waiting++
		case r.Status == 429 && r.Code == "budget_exhausted":
			refused++
		default:
			t.Fatalf("%s: %d %s", id, r.Status, r.Raw)
		}
	}
	if waiting != 10 || refused != 4 {
		t.Errorf("%d wait, %d refused", waiting, refused)
	}
	// One that needs a second person is refused at once.
	big := refund("sava", "o-1001", 600000, "big")
	ap := b.approve("lena", big, "sava")
	big.Approval, _ = ap.Body["approval"].(string)
	if r := b.Do(big); big.Approval == "" || r.Status != 429 {
		t.Errorf("above the approval limit: %d %s (approval %d)", r.Status, r.Raw, ap.Status)
	}
}
