package lab

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/gateway"
)

// Design targets of chapter 10.1 that are percentiles, measured as such.
// Everything runs on one machine over loopback: the numbers leave out the
// network between the parts and include the load the test itself makes.

// A critical revocation takes effect within 10 s at the 99th percentile. The
// clock starts when the operator sends the request and stops when the open
// flow ends at the client.
func TestRevocationReachesTheFlowInTime(t *testing.T) {
	const workers, each = 4, 50
	l, _ := startWith(t, Options{}, 1)
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	took := &latencies{}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range each {
				if err := func() error {
					s, err := l.Open("oto", "orders-broker", "incident")
					if err != nil {
						return err
					}
					c, err := l.Dial(0, "orders-broker", s)
					if err != nil {
						return err
					}
					defer c.Close()
					if err := echo(c, "hello"); err != nil {
						return err
					}
					start := time.Now()
					if r := l.H.Do("oto", "POST", "/v1/sessions/"+s.ID+"/revoke", map[string]string{"reason": "drill"}, l.H.WithProof("oto")); r.Status != 202 {
						return fmt.Errorf("revoke: %d %s", r.Status, r.Raw)
					}
					c.SetReadDeadline(start.Add(20 * time.Second))
					n, err := c.Read(make([]byte, 1))
					if n > 0 || err == nil {
						return fmt.Errorf("the revoked flow carried data")
					}
					took.add(time.Since(start))
					return nil
				}(); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	if n := len(took.d); n != workers*each {
		t.Fatalf("%d samples", n)
	}
	t.Logf("%d revocations: p50 %v, p95 %v, p99 %v, longest %v", len(took.d), took.pct(.5), took.pct(.95), took.pct(.99), took.pct(1))
	if p := took.pct(.99); p > 10*time.Second {
		t.Fatalf("p99 is %v, the target is 10 s", p)
	}
}

func raiseClientBudget(src string) string {
	return strings.Replace(src, "budgets: {clientPerMinute: 600, servicePerMinute: 60000}", "budgets: {clientPerMinute: 100000000, servicePerMinute: 100000000}", 1)
}

// STIT adds at most 5 ms at the 95th percentile and 15 ms at the 99th to an
// HTTP request. The same request goes to the same application, over TLS both
// times: straight, and through the gateway, on a route open to everybody (a
// signed-in request adds the check of its token).
func TestAddedLatencyOfTheGateway(t *testing.T) {
	const workers, each = 4, 1000
	l, _ := startWith(t, Options{Edit: raiseClientBudget}, 0)
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"price":2400000}`)
	})
	plain := httptest.NewServer(app)
	defer plain.Close()
	direct := httptest.NewTLSServer(app)
	defer direct.Close()
	edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: plain.URL}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := func(cfg *tls.Config) *http.Client {
		cfg.MinVersion = tls.VersionTLS13
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, MaxIdleConnsPerHost: workers}, Timeout: 10 * time.Second}
	}
	pool := direct.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	straight := client(&tls.Config{RootCAs: pool})
	through := client(&tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost})
	defer straight.CloseIdleConnections()
	defer through.CloseIdleConnections()

	without, with := &latencies{}, &latencies{}
	get := func(c *http.Client, base string, into *latencies) error {
		req, _ := http.NewRequest("GET", base+"/products/LD-1", nil)
		if c == through {
			req.Host = PublicHost
		}
		start := time.Now()
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("status %d %s", resp.StatusCode, resp.Header.Get("Stit-Reason"))
		}
		if into != nil {
			into.add(time.Since(start))
		}
		return nil
	}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each + 20 {
				a, b := without, with
				if i < 20 { // connections and caches warm up
					a, b = nil, nil
				}
				if err := get(straight, direct.URL, a); err != nil {
					t.Error("straight:", err)
					return
				}
				if err := get(through, "https://"+edge.Addr, b); err != nil {
					t.Error("through STIT:", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, c := range []struct {
		p     float64
		limit time.Duration
	}{{.5, 5 * time.Millisecond}, {.95, 5 * time.Millisecond}, {.99, 15 * time.Millisecond}} {
		a, b := without.pct(c.p), with.pct(c.p)
		t.Logf("p%g: %v straight, %v through STIT, %v added", c.p*100, a, b, b-a)
		if b-a > c.limit && !raceDetector {
			t.Errorf("p%g: STIT adds %v, the target is %v", c.p*100, b-a, c.limit)
		}
	}
}
