package lab

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/tunnel"
)

// The reference load of the specification (chapter 10.2): HTTP requests per
// second through the public gateway, concurrent private flows through the
// relays and the connector, new sessions per second at the control plane,
// and a policy with thousands of rules - all at the same time, on real
// components. What was reached is reported next to what was asked, together
// with CPU, memory and descriptors.
//
// It runs only when asked:
//
//	STIT_LOAD=1 go test -run TestReferenceLoad -v ./internal/lab/
//
// STIT_LOAD_SECONDS (default 60), STIT_LOAD_RPS (10000), STIT_LOAD_FLOWS
// (20000), STIT_LOAD_SESSIONS (200 per second), STIT_LOAD_RULES (5000) set
// the scale. With STIT_LOAD_WARMUP, a number of seconds, the flows are opened
// before the measurement starts and held through it. With STIT_LOAD_ZONE_LOSS
// as well, one zone (a relay with its flows and one of two gateways) is taken
// away half-way: clients open the lost flows again and go to the gateway that
// is left, at the same load. STIT_REPORT_DIR receives load.json. Everything runs on one
// machine, so load generators and components compete for the same cores:
// the numbers are a lower bound for a real deployment, not a capacity claim.

var regexpAddr = regexp.MustCompile(`127\.0\.0\.1:\d+`)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// echoProcess runs an echo server in its own process so that its sockets do
// not count against this process's descriptor limit.
func echoProcess(t *testing.T) string {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed for the out-of-process echo server")
	}
	script := `
import asyncio, sys
async def handle(r, w):
    try:
        while True:
            b = await r.read(65536)
            if not b:
                break
            w.write(b)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()
async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", 0, backlog=4096)
    print(srv.sockets[0].getsockname()[1], flush=True)
    async with srv:
        await srv.serve_forever()
asyncio.run(main())
`
	cmd := exec.Command(py, "-I", "-c", script)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return "127.0.0.1:" + strings.TrimSpace(line)
}

// latencies collects durations from many goroutines.
type latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

func (l *latencies) add(d time.Duration) { l.mu.Lock(); l.d = append(l.d, d); l.mu.Unlock() }

func (l *latencies) pct(p float64) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.d) == 0 {
		return 0
	}
	sort.Slice(l.d, func(i, j int) bool { return l.d[i] < l.d[j] })
	return l.d[int(p*float64(len(l.d)-1))]
}

// usage of this process: CPU seconds, peak RSS, open descriptors.
func selfUsage() (cpu time.Duration, maxRSS int64, fds int) {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	cpu = time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	maxRSS = ru.Maxrss
	if runtime.GOOS == "linux" {
		maxRSS *= 1024 // kilobytes there, bytes on macOS
	}
	for _, dir := range []string{"/dev/fd", "/proc/self/fd"} {
		if ents, err := os.ReadDir(dir); err == nil {
			fds = len(ents)
			break
		}
	}
	return
}

// procUsage asks ps about another process: CPU seconds and RSS bytes.
func procUsage(pid int) (time.Duration, int64) {
	out, err := exec.Command("ps", "-o", "time=,rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, 0
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return 0, 0
	}
	var cpu time.Duration
	parts := strings.Split(f[0], ":")
	for _, p := range parts {
		p = strings.SplitN(p, "-", 2)[len(strings.SplitN(p, "-", 2))-1]
		v, _ := strconv.ParseFloat(p, 64)
		cpu = cpu*60 + time.Duration(v*float64(time.Second))
	}
	rss, _ := strconv.ParseInt(f[1], 10, 64)
	return cpu, rss * 1024
}

// manyRules adds generated access rules for the orders broker: each names
// a group nobody is in, so they change no decision of the test - only the
// size of the policy the engine works through.
func manyRules(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "\n---\napiVersion: stit/v1\nkind: AccessPolicy\nmetadata: {tenant: workshop, environment: production, name: generated-%05d}\nspec:\n  service: orders-broker\n  principals: [\"group:team-%05d\"]\n  purposes: [incident]\n  requireDevice: true\n  maxSessionSeconds: 600\n  onDependencyFailure: deny\n", i, i)
	}
	return b.String()
}

func TestReferenceLoad(t *testing.T) {
	if os.Getenv("STIT_LOAD") == "" {
		t.Skip("set STIT_LOAD=1 to run the reference load (chapter 10.2)")
	}
	seconds := envInt("STIT_LOAD_SECONDS", 60)
	warmup := envInt("STIT_LOAD_WARMUP", 0)
	zoneLoss := os.Getenv("STIT_LOAD_ZONE_LOSS") != ""
	if zoneLoss && warmup == 0 {
		t.Fatal("STIT_LOAD_ZONE_LOSS needs STIT_LOAD_WARMUP: the flows have to be there before their zone is lost")
	}
	targetRPS := envInt("STIT_LOAD_RPS", 10000)
	targetFlows := envInt("STIT_LOAD_FLOWS", 20000)
	targetSessions := envInt("STIT_LOAD_SESSIONS", 200)
	rules := envInt("STIT_LOAD_RULES", 5000)
	const perSession = 250

	echoAddr := ""
	if os.Getenv("STIT_LOAD_ECHO") != "inproc" {
		echoAddr = echoProcess(t)
	}
	opts := Options{Edit: func(src string) string {
		if echoAddr == "" {
			m := regexp.MustCompile(`(?s)name: orders-broker\}.*?destination:\s*(\S+)`).FindStringSubmatch(src)
			echoAddr = m[1]
		}
		src = SetDestination(src, "orders-broker", echoAddr)
		// Room for the load: ceilings of the example are for a workshop,
		// not for a benchmark. Everything else stays as it is.
		src = strings.Replace(src, "budgets: {clientPerMinute: 600, servicePerMinute: 60000}", "budgets: {clientPerMinute: 100000000, servicePerMinute: 100000000}", 1)
		src = strings.Replace(src, "  destination: "+echoAddr+"\n", "  destination: "+echoAddr+"\n  limits: {maxFlowsPerSession: "+strconv.Itoa(perSession)+", idleTimeoutSeconds: "+strconv.Itoa(min(86400, max(900, seconds+600)))+"}\n", 1)
		// Held flows live as long as their session; a soak longer than the
		// example's 30 minutes needs a longer one (the policy allows 12 h).
		if seconds > 1500 {
			src = strings.Replace(src, "  service: orders-broker\n  principals: [\"group:ops\"]\n  purposes: [incident]\n  requireDevice: true\n  maxSessionSeconds: 1800", "  service: orders-broker\n  principals: [\"group:ops\"]\n  purposes: [incident]\n  requireDevice: true\n  maxSessionSeconds: 43200", 1)
		}
		return src + manyRules(rules)
	}}
	if os.Getenv("STIT_LOAD_LOG") != "" {
		opts.Log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	if url := testDatabaseURL(); url != "" {
		pg, drop, err := store.TempDatabase(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(drop)
		opts.Store = pg
		t.Log("control plane data in PostgreSQL")
	} else {
		t.Log("STIT_TEST_DATABASE_URL is not set: control plane data in memory")
	}
	if _, err := Bin("stit-connector"); err != nil {
		t.Skip(err)
	}
	opts.Dir = t.TempDir()
	releaseStart := time.Now()
	l, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	release := time.Since(releaseStart)
	if seconds > 1500 && !strings.Contains(string(l.Source), "maxSessionSeconds: 43200") {
		t.Fatal("the session length for the soak was not applied")
	}
	if !strings.Contains(string(l.Source), "generated-00000") {
		t.Fatal("the generated rules are not in the released policy")
	}
	conn, err := l.StartConnector("connector-1", ConnectorOptions{Config: func(c map[string]any) {
		c["tuning"].(map[string]any)["maxStreamsPerRelay"] = targetFlows + 1000
		// Every flow is recorded before it opens; the queue of events not
		// yet acknowledged by the control plane has to hold a burst of that
		// many openings, or new flows are refused (audit_unavailable).
		c["tuning"].(map[string]any)["maxQueuedEvents"] = 3 * targetFlows
	}})
	if err != nil {
		t.Fatal(err)
	}
	dumpOnFailure(t, conn)
	t.Cleanup(func() {
		// What the connector said besides routine flow lines.
		raw, err := os.ReadFile(conn.Log)
		if err != nil {
			return
		}
		seen := map[string]int{}
		for _, line := range strings.Split(string(raw), "\n") {
			if line == "" || strings.Contains(line, `"msg":"flow `) {
				continue
			}
			key := regexp.MustCompile(`"ts":\d+`).ReplaceAllString(line, "")
			if len(key) > 300 {
				key = key[:300]
			}
			seen[key]++
		}
		for k, n := range seen {
			t.Logf("connector %5d× %s", n, k)
		}
	})
	if err := l.WaitAvailable("orders-broker", 1, 20*time.Second); err != nil {
		t.Fatal(err)
	}

	// ---- the public side ----------------------------------------------------
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"sku":"`+r.PathValue("sku")+`","price":2400000}`)
	}))
	defer app.Close()
	names := []string{"gw-load"}
	if zoneLoss {
		names = []string{"gw-load-a", "gw-load-b"}
	}
	var edges []*Edge
	for _, name := range names {
		e, err := l.startGateway(name, len(names), map[string]gateway.Backend{"shop-web": {URL: app.URL}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		edges = append(edges, e)
	}

	reasons := map[string]int{}
	var reasonsMu sync.Mutex
	note := func(kind string, err error) {
		msg := err.Error()
		msg = regexpAddr.ReplaceAllString(msg, "<addr>")
		reasonsMu.Lock()
		reasons[kind+": "+msg]++
		reasonsMu.Unlock()
	}
	// Flows: opened as fast as they are accepted, then held open; each
	// carries one exchange when opened and one more at the end.
	pool := l.Pool()
	var flowsUp, flowErr atomic.Int64
	flowLat := &latencies{}
	var held []*tunnel.Conn
	var heldMu sync.Mutex
	flowWorkers := 64
	openFlows := func(until time.Time) {
		var fwg sync.WaitGroup
		for w := 0; w < flowWorkers; w++ {
			fwg.Add(1)
			go func(w int) {
				defer fwg.Done()
				var s *Session
				used := perSession
				for time.Now().Before(until) {
					if flowsUp.Load()+flowErr.Load() >= int64(targetFlows) {
						return
					}
					if used >= perSession {
						var err error
						if s, err = l.Open("oto", "orders-broker", "incident"); err != nil {
							flowErr.Add(1)
							time.Sleep(50 * time.Millisecond)
							continue
						}
						used = 0
					}
					used++
					t0 := time.Now()
					c, _, err := pool.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key)
					if err == nil {
						err = echo(c, "hello")
					}
					if err != nil {
						flowErr.Add(1)
						note("flow", err)
						if c != nil {
							c.Close()
						}
						continue
					}
					flowLat.add(time.Since(t0))
					flowsUp.Add(1)
					heldMu.Lock()
					held = append(held, c)
					heldMu.Unlock()
				}
			}(w)
		}
		fwg.Wait()
	}
	// With a warm-up the flows are there before the clock starts, as in the
	// specification's order; without, all of it begins at once.
	var warmed time.Duration
	if warmup > 0 {
		begin := time.Now()
		openFlows(begin.Add(time.Duration(warmup) * time.Second))
		warmed = time.Since(begin)
	}

	cpu0, _, _ := selfUsage()
	ccpu0, _ := procUsage(conn.Cmd.Process.Pid)
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	var wg sync.WaitGroup

	// HTTP: closed loop, enough workers for the target on this machine.
	var httpOK, httpErr, httpMoved atomic.Int64
	var zoneGone atomic.Bool
	httpLat := &latencies{}
	workers := 256
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost}, MaxIdleConnsPerHost: 2, DisableCompression: true}
			client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
			defer tr.CloseIdleConnections()
			// Paced per worker so the total aims at the target, not above it.
			interval := time.Duration(float64(time.Second) * float64(workers) / float64(targetRPS))
			next := time.Now()
			edge := w % len(edges)
			for i := 0; time.Now().Before(deadline); i++ {
				if d := time.Until(next); d > 0 {
					time.Sleep(d)
				}
				next = next.Add(interval)
				get := func() (*http.Response, error) {
					req, _ := http.NewRequest("GET", "https://"+edges[edge].Addr+"/products/LD-"+strconv.Itoa(i%1000), nil)
					req.Host = PublicHost
					return client.Do(req)
				}
				t0 := time.Now()
				resp, err := get()
				if err != nil && zoneGone.Load() && edge == 0 {
					// As a browser does with the next address of the name.
					edge = 1
					httpMoved.Add(1)
					resp, err = get()
				}
				if err != nil {
					httpErr.Add(1)
					note("http", err)
					continue
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					httpErr.Add(1)
					note("http", fmt.Errorf("status %d %s", resp.StatusCode, resp.Header.Get("Stit-Reason")))
					continue
				}
				httpOK.Add(1)
				httpLat.add(time.Since(t0))
			}
		}(w)
	}

	// Sessions: paced at the target rate.
	var sessOK, sessErr atomic.Int64
	sessLat := &latencies{}
	sessWorkers := 32
	for w := 0; w < sessWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			interval := time.Duration(float64(time.Second) * float64(sessWorkers) / float64(targetSessions))
			next := time.Now()
			for time.Now().Before(deadline) {
				if d := time.Until(next); d > 0 {
					time.Sleep(d)
				}
				next = next.Add(interval)
				t0 := time.Now()
				if _, err := l.Open("oto", "orders-broker", "incident"); err != nil {
					sessErr.Add(1)
					continue
				}
				sessOK.Add(1)
				sessLat.add(time.Since(t0))
			}
		}()
	}

	if warmup == 0 {
		openFlows(deadline)
	}
	opened := warmed
	if warmup == 0 {
		opened = time.Since(deadline.Add(-time.Duration(seconds) * time.Second))
	}
	peakFlows := flowsUp.Load()
	_, _, fdsPeak := selfUsage()
	var lost, notBack atomic.Int64
	var back, relayGone time.Duration
	backLat := &latencies{}
	if zoneLoss {
		time.Sleep(time.Until(deadline.Add(-time.Duration(seconds) * time.Second / 2)))
		gone := time.Now()
		zoneGone.Store(true)
		// The clients do not wait for the zone to finish dying.
		var died sync.WaitGroup
		died.Go(func() {
			edges[0].Stop()
			l.Relays[0].Stop()
			relayGone = time.Since(gone)
		})
		// Every client looks after its own flow: one that was cut is opened
		// again, with a session of its own per perSession flows.
		look := func() {
			var rwg sync.WaitGroup
			for w := 0; w < flowWorkers; w++ {
				rwg.Add(1)
				go func(w int) {
					defer rwg.Done()
					var s *Session
					used := perSession
					for i := w; i < len(held); i += flowWorkers {
						if echo(held[i], "are you there") == nil {
							continue
						}
						lost.Add(1)
						held[i].Close()
						var err error
						for time.Now().Before(deadline) {
							if used >= perSession {
								if s, err = l.Open("oto", "orders-broker", "incident"); err != nil {
									time.Sleep(50 * time.Millisecond)
									continue
								}
								used = 0
							}
							used++
							var c *tunnel.Conn
							if c, _, err = pool.Dial(context.Background(), "orders-broker", s.Grant, s.Audience, s.Key); err == nil {
								if err = echo(c, "hello again"); err == nil {
									held[i] = c
									backLat.add(time.Since(gone))
									break
								}
								c.Close()
							}
							note("flow opened again", err)
						}
						if err != nil {
							notBack.Add(1)
						}
					}
				}(w)
			}
			rwg.Wait()
		}
		look()
		back = time.Since(gone)
		died.Wait()
		// A flow looked at before its relay had closed it was still there
		// then: once more, now that the zone is gone.
		before := lost.Load()
		look()
		if lost.Load() > before {
			back = time.Since(gone)
		}
	}
	wg.Wait()
	elapsed := time.Duration(seconds) * time.Second

	// Every held flow still carries data at the end.
	var alive atomic.Int64
	var awg sync.WaitGroup
	heldMu.Lock()
	sem := make(chan struct{}, 256)
	for _, c := range held {
		awg.Add(1)
		sem <- struct{}{}
		go func(c *tunnel.Conn) {
			defer awg.Done()
			defer func() { <-sem }()
			if err := echo(c, "still here"); err == nil {
				alive.Add(1)
			} else {
				note("held flow at the end", err)
			}
			c.Close()
		}(c)
	}
	heldMu.Unlock()
	awg.Wait()

	cpu1, maxRSS, _ := selfUsage()
	ccpu1, crss := procUsage(conn.Cmd.Process.Pid)
	ops := httpOK.Load() + sessOK.Load() + flowsUp.Load()
	type row struct {
		Load    string  `json:"load"`
		Target  string  `json:"target"`
		Reached string  `json:"reached"`
		P50ms   float64 `json:"p50_ms"`
		P95ms   float64 `json:"p95_ms"`
		P99ms   float64 `json:"p99_ms"`
		Errors  int64   `json:"errors"`
	}
	rows := []row{
		{"HTTP through the gateway (TLS 1.3, route with a response schema)", fmt.Sprintf("%d/s", targetRPS), fmt.Sprintf("%.0f/s", float64(httpOK.Load())/elapsed.Seconds()), ms(httpLat.pct(.5)), ms(httpLat.pct(.95)), ms(httpLat.pct(.99)), httpErr.Load()},
		{"concurrent private flows (relay + Rust connector)", strconv.Itoa(targetFlows), fmt.Sprintf("%d opened, %d alive at the end", peakFlows, alive.Load()), ms(flowLat.pct(.5)), ms(flowLat.pct(.95)), ms(flowLat.pct(.99)), flowErr.Load()},
		{"new sessions (decision, grant, database record)", fmt.Sprintf("%d/s", targetSessions), fmt.Sprintf("%.0f/s", float64(sessOK.Load())/elapsed.Seconds()), ms(sessLat.pct(.5)), ms(sessLat.pct(.95)), ms(sessLat.pct(.99)), sessErr.Load()},
	}
	resources := map[string]any{
		"seconds": seconds, "rules": rules, "releaseWithRulesSeconds": release.Seconds(), "flowsOpenedAfterSeconds": opened.Seconds(), "warmupSeconds": warmed.Seconds(),
		"goProcessCPUSeconds": (cpu1 - cpu0).Seconds(), "goProcessMaxRSSMiB": maxRSS >> 20, "goProcessFDsAtPeak": fdsPeak,
		"connectorCPUSeconds": (ccpu1 - ccpu0).Seconds(), "connectorRSSMiB": crss >> 20,
		"cpuMillisPer1000Operations": ((cpu1 - cpu0) + (ccpu1 - ccpu0)).Seconds() * 1e6 / float64(max(ops, 1)),
		"cores":                      runtime.NumCPU(), "os": runtime.GOOS + "/" + runtime.GOARCH,
		"note": "control plane, relays, gateway, application stand-in and all load generators share this process and its cores; the echo destination runs in a separate process",
	}
	if zoneLoss {
		resources["zoneLostFlows"] = lost.Load()
		resources["zoneFlowsNotOpenedAgain"] = notBack.Load()
		resources["zoneFlowsBackP50Seconds"] = backLat.pct(.5).Seconds()
		resources["zoneFlowsBackP95Seconds"] = backLat.pct(.95).Seconds()
		resources["zoneAllFlowsBackSeconds"] = back.Seconds()
		resources["zoneStoppedAfterSeconds"] = relayGone.Seconds()
		resources["zoneHTTPClientsMoved"] = httpMoved.Load()
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n%-52s %10s %34s %9s %9s %9s %7s\n", "load", "target", "reached", "p50 ms", "p95 ms", "p99 ms", "errors")
	for _, r := range rows {
		fmt.Fprintf(&out, "%-52s %10s %34s %9.2f %9.2f %9.2f %7d\n", r.Load, r.Target, r.Reached, r.P50ms, r.P95ms, r.P99ms, r.Errors)
	}
	keys := make([]string, 0, len(resources))
	for k := range resources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&out, "  %-30s %v\n", k, resources[k])
	}
	for i, n := range l.Relays {
		st := n.Relay.Stats()
		keys := make([]string, 0, len(st))
		for k := range st {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%d", k, st[k]))
		}
		fmt.Fprintf(&out, "  relay %d: %s\n", i, strings.Join(parts, " "))
	}
	rk := make([]string, 0, len(reasons))
	for k := range reasons {
		rk = append(rk, k)
	}
	sort.Strings(rk)
	for _, k := range rk {
		fmt.Fprintf(&out, "  error %6d  %s\n", reasons[k], k)
	}
	t.Log(out.String())
	if dir := os.Getenv("STIT_REPORT_DIR"); dir != "" {
		raw, _ := json.MarshalIndent(map[string]any{"test": "reference-load", "at": time.Now().UTC().Format(time.RFC3339), "rows": rows, "resources": resources}, "", "  ")
		os.WriteFile(filepath.Join(dir, "load.json"), raw, 0o644)
	}
	// What must hold under load, whatever the throughput: nothing that was
	// opened was lost, and errors are a small share.
	if alive.Load() != peakFlows {
		t.Errorf("%d of %d held flows did not survive the load", peakFlows-alive.Load(), peakFlows)
	}
	if zoneLoss && (lost.Load() == 0 || httpMoved.Load() == 0) {
		t.Errorf("the loss of the zone cut %d flows and moved %d HTTP clients: it was not felt", lost.Load(), httpMoved.Load())
	}
	for _, r := range rows {
		if r.Errors > 0 {
			t.Logf("%s: %d errors", r.Load, r.Errors)
		}
	}
	if httpErr.Load()*100 > httpOK.Load()+1 || sessErr.Load()*100 > sessOK.Load()+1 {
		t.Errorf("more than 1%% of requests failed: http %d/%d, sessions %d/%d", httpErr.Load(), httpOK.Load(), sessErr.Load(), sessOK.Load())
	}
}
