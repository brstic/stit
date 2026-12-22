package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/revocation"
)

// names is the resolver of the test: what each name answers.
type names map[string][]string

func (n names) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, a := range n[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	if len(out) == 0 {
		return nil, errors.New("no such host")
	}
	return out, nil
}

type world struct {
	t       *testing.T
	proxy   *httptest.Server
	p       *Proxy
	names   names
	mu      sync.Mutex
	routes  map[string]string // checked address -> where the test really listens
	dialled []string
	lookups []string
	events  []audit.Event
	seen    []string // requests the payment provider received
}

func (w *world) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	w.mu.Lock()
	w.lookups = append(w.lookups, host)
	w.mu.Unlock()
	return w.names.LookupNetIP(ctx, network, host)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, routes: map[string]string{}, names: names{}}
	// The payment provider: a TLS server with a certificate for its name.
	pay := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.mu.Lock()
		w.seen = append(w.seen, r.Method+" "+r.URL.RequestURI()+" "+string(body)+" via="+r.Header.Get("Proxy-Authorization"))
		w.mu.Unlock()
		if r.URL.Path == "/v1/charges/confirm" {
			http.Redirect(rw, r, "https://internal.payments.example/admin", http.StatusFound)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"charged":true}`)
	}))
	pay.StartTLS()
	t.Cleanup(pay.Close)
	// A registered internal service.
	orders := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "orders-broker") }))
	t.Cleanup(orders.Close)
	// Something on the internal network nobody registered.
	internal := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "internal admin panel") }))
	t.Cleanup(internal.Close)

	src := string(examples.Workshop("target"))
	re := regexp.MustCompile(`(?s)(name: orders-broker\}.*?destination:\s*)\S+`)
	if !re.MatchString(src) {
		t.Fatal("the example changed: orders-broker has no destination")
	}
	src = re.ReplaceAllString(src, "${1}"+orders.Listener.Addr().String())
	// One more rule for the tunnel tests: a destination without method
	// control, and a small budget.
	src = strings.Replace(src, `      purpose: "card payments"
      perMinute: 120`, `      purpose: "card payments"
      perMinute: 120
    - {host: "*.updates.example", ports: [443], purpose: "signed updates", perMinute: 3}`, 1)
	if !strings.Contains(src, "updates.example") {
		t.Fatal("the example changed: the egress rule was not added")
	}
	fixed, err := enforce.NewFixed("workshop", "production", []byte(src), budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	w.names["api.payments.example"] = []string{"93.184.216.34"}
	w.names["cdn.updates.example"] = []string{"93.184.216.35"}
	w.routes["93.184.216.34:443"] = pay.Listener.Addr().String()
	w.routes["93.184.216.35:443"] = pay.Listener.Addr().String()
	w.routes["10.0.9.9:443"] = internal.Listener.Addr().String()
	w.routes["169.254.169.254:80"] = internal.Listener.Addr().String()
	w.routes[orders.Listener.Addr().String()] = orders.Listener.Addr().String()
	w.p = &Proxy{
		Source:   fixed,
		Peer:     func(r *http.Request) (string, error) { return r.Header.Get("X-Test-Workload"), nil },
		Resolver: w,
		Roots:    pay.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			w.mu.Lock()
			w.dialled = append(w.dialled, addr)
			real, ok := w.routes[addr]
			w.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("test: nothing listens at %s", addr)
			}
			return net.Dial("tcp", real)
		},
		Events: func(e audit.Event) { w.mu.Lock(); w.events = append(w.events, e); w.mu.Unlock() },
	}
	// The provider's certificate is for example.com and 127.0.0.1; the
	// proxy checks it against the name the workload asked for, so the test
	// names the provider the way its certificate does.
	w.proxy = httptest.NewServer(w.p)
	t.Cleanup(w.proxy.Close)
	return w
}

// plain sends a request to the proxy in absolute form, as a workload does.
func (w *world) plain(workload, method, target, body string) (*http.Response, string) {
	w.t.Helper()
	req, err := http.NewRequest(method, w.proxy.URL, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	u, err := url.Parse(target)
	if err != nil {
		w.t.Fatal(err)
	}
	// Absolute form on the wire.
	req.URL.Opaque = target
	req.Host = u.Host
	req.Header.Set("X-Test-Workload", workload)
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// tunnel asks for a CONNECT tunnel and returns the status and the connection.
func (w *world) tunnel(workload, target string) (int, string, net.Conn, *bufio.Reader) {
	w.t.Helper()
	c, err := net.Dial("tcp", w.proxy.Listener.Addr().String())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Test-Workload: %s\r\n\r\n", target, target, workload)
	br := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		w.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("Stit-Reason"), c, br
}

func (w *world) dials() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.dialled...)
}

func TestTheStartingStateIsRefusal(t *testing.T) {
	w := newWorld(t)
	w.names["evil.example"] = []string{"198.51.100.7"}
	for name, c := range map[string]struct {
		workload, method, target string
		status                   int
		reason                   string
	}{
		"no identity":                    {"", "GET", "http://api.payments.example:443/v1/charges", 407, "identity_required"},
		"an unknown workload":            {"cryptominer", "POST", "http://api.payments.example:443/v1/charges", 403, "caller_not_declared_workload"},
		"a destination nobody named":     {"shop-web", "GET", "http://evil.example/exfil?d=1", 403, "egress_not_allowed"},
		"another workload's destination": {"orders-api", "POST", "http://api.payments.example:443/v1/charges", 403, "egress_not_allowed"},
		"another port":                   {"shop-web", "POST", "http://api.payments.example:8443/v1/charges", 403, "egress_not_allowed"},
		"another method":                 {"shop-web", "DELETE", "http://api.payments.example:443/v1/charges", 403, "egress_not_allowed"},
		"another path":                   {"shop-web", "POST", "http://api.payments.example:443/v1/refunds", 403, "egress_not_allowed"},
		"a path that walks out":          {"shop-web", "POST", "http://api.payments.example:443/v1/charges/../refunds", 403, "egress_not_allowed"},
		"an encoded slash":               {"shop-web", "POST", "http://api.payments.example:443/v1/charges%2f..%2frefunds", 400, "path_ambiguous"},
		"the metadata address":           {"shop-web", "GET", "http://169.254.169.254/latest/meta-data/", 403, "egress_destination_protected"},
	} {
		resp, body := w.plain(c.workload, c.method, c.target, "{}")
		if resp.StatusCode != c.status || resp.Header.Get("Stit-Reason") != c.reason {
			t.Errorf("%s: %d %q %s, want %d %q", name, resp.StatusCode, resp.Header.Get("Stit-Reason"), body, c.status, c.reason)
		}
	}
	if d := w.dials(); len(d) != 0 {
		t.Fatalf("refused requests caused outbound connections: %v", d)
	}
	// A name no rule could match is not even resolved.
	w.mu.Lock()
	lookups := strings.Join(w.lookups, " ")
	w.mu.Unlock()
	if strings.Contains(lookups, "evil.example") {
		t.Fatalf("the proxy resolved a name nobody allowed: %s", lookups)
	}
	if w.p.Counts()["egress_not_allowed"] == 0 || len(w.events) == 0 {
		t.Fatalf("refusals were not counted or recorded: %v", w.p.Counts())
	}
}

func TestAllowedRequestLeavesEncryptedAndChecked(t *testing.T) {
	w := newWorld(t)
	// The provider's test certificate names example.com.
	w.names["example.com"] = []string{"93.184.216.34"}
	src := w.p.Source.(*enforce.Fixed)
	for i := range src.Active.Set.Egress["shop-web"].Spec.Allow {
		if r := &src.Active.Set.Egress["shop-web"].Spec.Allow[i]; r.Host == "api.payments.example" {
			r.Host = "example.com"
		}
	}
	resp, body := w.plain("shop-web", "POST", "http://example.com:443/v1/charges", `{"amount":2400000}`)
	if resp.StatusCode != 200 || body != `{"charged":true}` {
		t.Fatalf("allowed request: %d %s %s", resp.StatusCode, resp.Header.Get("Stit-Reason"), body)
	}
	// It went to the address that was checked, over TLS, without the
	// workload's proxy credentials.
	if d := w.dials(); len(d) != 1 || d[0] != "93.184.216.34:443" {
		t.Fatalf("dialled %v", d)
	}
	w.mu.Lock()
	seen := strings.Join(w.seen, "\n")
	w.mu.Unlock()
	if seen != `POST /v1/charges {"amount":2400000} via=` {
		t.Fatalf("the provider saw: %q", seen)
	}
	// A redirect is handed back, not followed: the next hop would be a new
	// destination and gets its own decision.
	resp, _ = w.plain("shop-web", "POST", "http://example.com:443/v1/charges/confirm", `{}`)
	if resp.StatusCode != 302 || len(w.dials()) != 2 {
		t.Fatalf("redirect: %d, dialled %v", resp.StatusCode, w.dials())
	}
	resp, _ = w.plain("shop-web", "GET", resp.Header.Get("Location"), "")
	if resp.StatusCode != 403 {
		t.Fatalf("the redirect target was reachable: %d", resp.StatusCode)
	}
	// A certificate for another name is not the destination.
	for i := range src.Active.Set.Egress["shop-web"].Spec.Allow {
		if r := &src.Active.Set.Egress["shop-web"].Spec.Allow[i]; r.Host == "example.com" {
			r.Host = "api.payments.example"
		}
	}
	resp, _ = w.plain("shop-web", "POST", "http://api.payments.example:443/v1/charges", `{}`)
	if resp.StatusCode != 502 || resp.Header.Get("Stit-Reason") != "destination_unreachable" {
		t.Fatalf("a destination with the wrong certificate answered: %d %s", resp.StatusCode, resp.Header.Get("Stit-Reason"))
	}
	// A method-restricted destination cannot be reached through a tunnel.
	if status, reason, _, _ := w.tunnel("shop-web", "api.payments.example:443"); status != 403 || reason != "method_control_required" {
		t.Fatalf("blind tunnel to a method-restricted destination: %d %q", status, reason)
	}
	// An oversized body does not leave.
	resp, _ = w.plain("shop-web", "POST", "http://api.payments.example:443/v1/charges", strings.Repeat("x", 2<<20))
	if resp.StatusCode != 413 {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
}

func TestTheFinalAddressDecides(t *testing.T) {
	w := newWorld(t)
	for name, answer := range map[string][]string{
		"a private address":            {"10.0.9.9"},
		"the metadata address":         {"169.254.169.254"},
		"loopback":                     {"127.0.0.1"},
		"an IPv6 unique local address": {"fd00::1"},
		"IPv4 mapped loopback":         {"::ffff:127.0.0.1"},
		"public first, private second": {"93.184.216.35", "10.0.9.9"},
		"private first, public second": {"10.0.9.9", "93.184.216.35"},
	} {
		w.names["cdn.updates.example"] = answer
		before := len(w.dials())
		status, reason, _, _ := w.tunnel("shop-web", "cdn.updates.example:443")
		if status != 403 || reason != "egress_destination_protected" {
			t.Errorf("%s: %d %q", name, status, reason)
		}
		if len(w.dials()) != before {
			t.Errorf("%s: an outbound connection was opened", name)
		}
	}
	// With an honest answer the tunnel opens, to the checked address, and
	// carries bytes both ways.
	w.names["cdn.updates.example"] = []string{"93.184.216.35"}
	status, reason, c, br := w.tunnel("shop-web", "cdn.updates.example:443")
	if status != 200 {
		t.Fatalf("tunnel: %d %q", status, reason)
	}
	tc := tls.Client(&bufConn{Conn: c, r: br}, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS through the tunnel: %v", err)
	}
	fmt.Fprintf(tc, "GET /v1/charges HTTP/1.1\r\nHost: cdn.updates.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("request through the tunnel: %v %v", resp, err)
	}
	if d := w.dials(); d[len(d)-1] != "93.184.216.35:443" {
		t.Fatalf("dialled %v", d)
	}
	// The answer changes between two connections (rebinding): the second
	// connection is decided on the second answer.
	w.names["cdn.updates.example"] = []string{"10.0.9.9"}
	if status, reason, _, _ := w.tunnel("shop-web", "cdn.updates.example:443"); status != 403 || reason != "egress_destination_protected" {
		t.Fatalf("after the answer changed: %d %q", status, reason)
	}
	// The destination's own budget: three a minute. Refused attempts did
	// not use it; one connection did.
	w.names["cdn.updates.example"] = []string{"93.184.216.35"}
	for i := 2; i <= 3; i++ {
		if status, _, _, _ := w.tunnel("shop-web", "cdn.updates.example:443"); status != 200 {
			t.Fatalf("connection %d within the budget: %d", i, status)
		}
	}
	if status, reason, _, _ := w.tunnel("shop-web", "cdn.updates.example:443"); status != 429 || reason != "budget_exhausted" {
		t.Fatalf("over the budget: %d %q", status, reason)
	}
}

func TestRegisteredServiceIsReachedByNameOnly(t *testing.T) {
	w := newWorld(t)
	// shop-web may call orders-broker: the name goes to the registry's
	// address, without DNS.
	resp, body := w.plain("shop-web", "GET", "http://orders-broker/", "")
	if resp.StatusCode != 200 || body != "orders-broker" {
		t.Fatalf("registered service: %d %s %s", resp.StatusCode, resp.Header.Get("Stit-Reason"), body)
	}
	w.mu.Lock()
	lookups := len(w.lookups)
	w.mu.Unlock()
	if lookups != 0 {
		t.Fatal("a registered service was looked up in DNS")
	}
	// The same service by its address is just an internal address.
	addr := w.dials()[0]
	resp, _ = w.plain("shop-web", "GET", "http://"+addr+"/", "")
	if resp.StatusCode != 403 {
		t.Fatalf("a registered service was reachable by address: %d", resp.StatusCode)
	}
	// A service the workload was not given.
	resp, _ = w.plain("shop-web", "GET", "http://orders-db:5432/", "")
	if resp.StatusCode != 403 || resp.Header.Get("Stit-Reason") != "egress_not_allowed" {
		t.Fatalf("a service outside the policy: %d %s", resp.StatusCode, resp.Header.Get("Stit-Reason"))
	}
	if status, reason, _, _ := w.tunnel("report-worker", "orders-db:5432"); status != 403 || reason != "egress_not_allowed" {
		t.Fatalf("tunnel to a service outside the policy: %d %q", status, reason)
	}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// A revoked application gets nothing out, and the others are not touched.
func TestARevokedApplicationHasNoWayOut(t *testing.T) {
	w := newWorld(t)
	ask := func(workload string) string {
		_, reason, _, _ := w.tunnel(workload, "cdn.updates.example:443")
		return reason
	}
	if r := ask("orders-api"); r == "workload_revoked" {
		t.Fatal("refused before it was revoked")
	}
	status, reason, held, _ := w.tunnel("shop-web", "cdn.updates.example:443")
	if status != 200 {
		t.Fatalf("no tunnel: %d %s", status, reason)
	}
	w.p.Source.Revoked().Merge(revocation.Set{Epoch: 1, Workloads: map[string]int64{"orders-api": time.Now().Unix()}})
	held.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var ne net.Error
	if _, err := held.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("the tunnel of another application ended: %v", err)
	}
	before := len(w.dials())
	if r := ask("orders-api"); r != "workload_revoked" {
		t.Errorf("reason %q", r)
	}
	if len(w.dials()) != before {
		t.Error("the proxy still connected")
	}
	if r := ask("shop-web"); r == "workload_revoked" {
		t.Error("another application was refused")
	}
	// Its turn: what was open is cut too.
	w.p.Source.Revoked().Merge(revocation.Set{Epoch: 2, Workloads: map[string]int64{"shop-web": time.Now().Unix()}})
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := held.Read(make([]byte, 1)); err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Errorf("the open tunnel was not cut: %v", err)
	}
	// A sidecar started again afterwards.
	w.p.Since = time.Now().Add(time.Minute).Unix()
	if r := ask("orders-api"); r == "workload_revoked" {
		t.Error("refused after a new start")
	}
}
