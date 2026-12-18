package lab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/tunnel"
)

func percentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[int(float64(len(d)-1)*p)]
}

// T15, access: a zone is switched off while allowed sessions are being
// measured from every zone. New flows go through the zones that are left;
// flows that ran through the lost relay may end; revocation keeps working;
// the zone returns without a reconnect storm breaking anything.
//
// The availability profile chosen for this test is the one of §10.1: the
// synthetic allowed session, tried from independent zones, must succeed.
// With one of three zones lost, every probe must still get through.
func TestT15ZoneOutageAccess(t *testing.T) {
	l, _ := startWith(t, Options{Zones: []string{"zone-a", "zone-b", "zone-c"}}, 2)
	if err := l.WaitAvailable("orders-broker", 2, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	pool := l.Pool()
	type sample struct {
		at    time.Duration
		took  time.Duration
		relay int
		err   error
		// retried marks a flow that was cut by the loss of its zone while
		// in use and was repeated once through the pool, as a client does.
		retried bool
	}
	var mu sync.Mutex
	var samples []sample
	start := time.Now()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var sessions atomic.Int64
	// Six clients: each opens sessions as an operator would and pushes a
	// kilobyte through a new flow, again and again.
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			msg := string(make([]byte, 1024))
			var s *Session
			uses := 0
			for {
				select {
				case <-stop:
					return
				default:
				}
				if s == nil || uses >= 12 {
					var err error
					if s, err = l.Open("oto", "orders-broker", "incident"); err != nil {
						mu.Lock()
						samples = append(samples, sample{at: time.Since(start), err: fmt.Errorf("session: %w", err)})
						mu.Unlock()
						time.Sleep(50 * time.Millisecond)
						s = nil
						continue
					}
					sessions.Add(1)
					uses = 0
				}
				uses++
				t0 := time.Now()
				try := func() (int, error) {
					c, relay, err := pool.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key)
					if err == nil {
						err = echo(c, msg)
						c.Close()
					}
					return relay, err
				}
				relay, err := try()
				retried := false
				if err != nil && cutByZone(err) {
					// The flow was open when its relay went away. The
					// exchange is idempotent, so the client repeats it; the
					// pool picks a zone that answers.
					retried = true
					relay, err = try()
				}
				mu.Lock()
				samples = append(samples, sample{at: t0.Sub(start), took: time.Since(t0), relay: relay, err: err, retried: retried})
				mu.Unlock()
				time.Sleep(15 * time.Millisecond)
			}
		}(w)
	}
	// Long-lived flows, two pinned to each zone.
	held, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	doomed, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	var pinned [3]*tunnel.Conn
	for z := range pinned {
		if pinned[z], err = l.Dial(z, "orders-broker", held); err != nil {
			t.Fatal(err)
		}
		defer pinned[z].Close()
	}
	victim, err := l.Dial(1, "orders-db", doomed)
	if err != nil {
		t.Fatal(err)
	}
	defer victim.Close()

	time.Sleep(1500 * time.Millisecond)
	lost := time.Since(start)
	l.Relays[0].Stop() // zone-a is gone: listeners closed, every connection cut
	time.Sleep(1 * time.Second)

	// Revocation during the outage, measured to the moment the flow ends.
	rv := time.Now()
	if r := l.H.Do("oto", "POST", "/v1/sessions/"+doomed.ID+"/revoke", map[string]string{"reason": "during the outage"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revocation during the outage: %d %s", r.Status, r.Raw)
	}
	if _, ok := ended(victim, 10*time.Second); !ok {
		t.Fatal("revocation did not end the flow during the zone outage")
	}
	revoked := time.Since(rv)

	time.Sleep(1500 * time.Millisecond)
	back := time.Since(start)
	if err := l.RestartRelay(0); err != nil {
		t.Fatal(err)
	}
	if !Wait(15*time.Second, func() bool { return l.Available("orders-broker")[0] == 2 }) {
		t.Fatalf("connectors did not return to the restored zone: %v", l.Available("orders-broker"))
	}
	returned := time.Since(start) - back
	time.Sleep(1 * time.Second)
	close(stop)
	wg.Wait()

	var before, during, after, failed, retried int
	var took []time.Duration
	perRelay := map[int]int{}
	var throughDead int
	for _, s := range samples {
		switch {
		case s.at < lost:
			before++
		case s.at < back:
			during++
			if s.err == nil && s.relay == 0 {
				throughDead++
			}
		default:
			after++
		}
		if s.retried {
			retried++
		}
		if s.err != nil {
			failed++
			t.Errorf("probe at %v failed: %v", s.at.Round(time.Millisecond), s.err)
			continue
		}
		perRelay[s.relay]++
		took = append(took, s.took)
	}
	if before < 20 || during < 20 || after < 10 {
		t.Fatalf("too few probes to say anything: %d before, %d during, %d after", before, during, after)
	}
	if throughDead != 0 {
		t.Errorf("%d flows went through a relay that was switched off", throughDead)
	}
	if perRelay[0] == 0 {
		t.Error("the restored zone carried no flows")
	}
	// Flows through the lost relay ended (that is allowed); the others did not.
	if _, ok := ended(pinned[0], 2*time.Second); !ok {
		t.Error("a flow through the lost relay is still open")
	}
	for z := 1; z < 3; z++ {
		if err := echo(pinned[z], "survivor"); err != nil {
			t.Errorf("a flow through zone %d was cut by the loss of another zone: %v", z, err)
		}
	}
	total := before + during + after
	t.Logf("probes: %d (%d before, %d during the outage, %d after), failed %d, repeated after a cut flow %d, availability %.3f%%", total, before, during, after, failed, retried, 100*float64(total-failed)/float64(total))
	// A repeat is the client's answer to a flow cut by the loss of its
	// zone; it may happen only around the moment the zone went away.
	if retried > 12 {
		t.Errorf("%d flows had to be repeated; a zone loss should cut only the flows open at that moment", retried)
	}
	t.Logf("flow setup + 1 KiB echo: p50 %v, p95 %v, p99 %v; sessions opened: %d; flows per zone: %v", percentile(took, 0.5).Round(time.Millisecond), percentile(took, 0.95).Round(time.Millisecond), percentile(took, 0.99).Round(time.Millisecond), sessions.Load(), perRelay)
	t.Logf("revocation during the outage ended the flow in %v (goal: p99 up to 10 s); connectors were back on the restored zone %v after it returned", revoked.Round(time.Millisecond), returned.Round(time.Millisecond))
	if revoked > 10*time.Second {
		t.Errorf("revocation took %v", revoked)
	}
}

// T15, obligations: a zone is lost in the middle of binding operations - at
// the worst moments: after the permit was spent but before the effect, and
// after the effect but before the answer. Whatever a client was told is
// confirmed is there afterwards, once; whatever it was not told is finished
// once by its retry in another zone.
func TestT15ZoneOutageKeepsConfirmedObligations(t *testing.T) {
	o := BusinessOptions{}
	if pg, cleanup, err := store.TempDatabase(context.Background(), testDatabaseURL()); err == nil {
		o.OrdersData = pg
		t.Cleanup(cleanup)
		t.Log("orders data in PostgreSQL")
	} else {
		t.Logf("orders data in memory (%v)", err)
	}
	b := business(t, o)
	const n, amount = 60, 20000
	ctx := context.Background()
	if err := b.OrdersData.Tx(ctx, Tenant, func(tx store.Tx) error {
		for i := 0; i < n; i++ {
			if err := broker.SeedOrder(tx, broker.Order{OrderID: fmt.Sprintf("o-z%03d", i), Owner: "c-77", Status: "paid", Total: amount, Currency: "RSD", Day: "2026-12-17", Paid: true, RecipientConfirmed: true}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Zone 0 dies between operation 20 and 40. Every request that is inside
	// it at that time is cut at one of the two worst points.
	var dead atomic.Bool
	var cut atomic.Int64
	b.Orders[0].Fault = func(point string) error {
		if !dead.Load() {
			return nil
		}
		k := cut.Add(1)
		if (point == "after_verify" && k%2 == 1) || point == "before_reply" {
			return errors.New("zone lost")
		}
		return nil
	}
	confirmed := map[string]string{} // order -> refund id the client was given
	interrupted, retried := 0, 0
	for i := 0; i < n; i++ {
		dead.Store(i >= 20 && i < 40)
		order := fmt.Sprintf("o-z%03d", i)
		op := refund("sava", order, amount, "refund-"+order)
		// The client prefers "its" zone and moves on when it gets no answer
		// it can rely on. The intent stays the same: it is the same refund.
		for try := 0; try < 3; try++ {
			zone := (i + try) % 3
			if dead.Load() && zone != 0 && try == 0 {
				zone = 0 // make sure the dying zone is the one that gets asked first
			}
			a := b.Authorize(op)
			if a.Grant == "" {
				t.Fatalf("%s: authorize: %d %s", order, a.Result.Status, a.Result.Raw)
			}
			r := b.Execute(b.Orders[zone], op, a)
			if r.Status == 200 {
				id, _ := r.Row()["refund_id"].(string)
				if id == "" {
					t.Fatalf("%s: confirmed without a refund id: %s", order, r.Raw)
				}
				confirmed[order] = id
				break
			}
			if r.Status != 500 {
				t.Fatalf("%s: zone %d answered %d %s", order, zone, r.Status, r.Raw)
			}
			interrupted++
			if try > 0 {
				retried++
			}
			b.H.Advance(7 * time.Second)
		}
		b.H.Advance(7 * time.Second)
		if i%8 == 7 {
			if err := b.Sync(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if interrupted < 10 {
		t.Fatalf("the outage interrupted only %d operations", interrupted)
	}
	if len(confirmed) != n {
		t.Fatalf("%d of %d refunds were confirmed in the end", len(confirmed), n)
	}
	// What the records say.
	count, total := b.refunds(t)
	if count != n || total != n*amount {
		t.Fatalf("ledger: %d refunds totalling %d; clients were told %d totalling %d", count, total, n, n*amount)
	}
	if err := b.OrdersData.Tx(ctx, Tenant, func(tx store.Tx) error {
		for order, id := range confirmed {
			var rf map[string]any
			if _, err := tx.GetDoc(broker.KindRefund, order, &rf); err != nil {
				return fmt.Errorf("confirmed refund of %s is gone: %w", order, err)
			}
			if rf["refund_id"] != id || rf["amount"] != float64(amount) {
				return fmt.Errorf("refund of %s differs from what was confirmed: %v", order, rf)
			}
		}
		docs, err := tx.ListDocs(broker.KindRefund, "", 1000)
		if err != nil {
			return err
		}
		if len(docs) != n {
			return fmt.Errorf("%d refund records for %d orders", len(docs), n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d binding operations, %d interrupted by the loss of the zone (%d of them more than once); confirmed %d, recorded %d, total %d", n, interrupted, retried, len(confirmed), count, total)
}

func testDatabaseURL() string { return os.Getenv("STIT_TEST_DATABASE_URL") }

// cutByZone reports whether an error is a flow ending under the client's
// hands (connection closed or reset), as opposed to a refusal or a timeout.
func cutByZone(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection reset") || strings.Contains(msg, "broken pipe") || strings.Contains(msg, "EOF")
}
