package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	qhttp3 "github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/cli"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/run"
)

const host = "shop.workshop.example"

// app is the application behind the gateway.
type app struct {
	mu   sync.Mutex
	seen []string
	hold chan struct{} // when set, answers wait for it
	in   chan struct{}
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.seen = append(a.seen, r.Method+" "+r.RequestURI+" "+string(body))
	hold := a.hold
	a.mu.Unlock()
	if hold != nil {
		a.in <- struct{}{}
		<-hold
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Alt-Svc", `h3="elsewhere.example:443"`)
	io.WriteString(w, `{"sku":"A-1","price":1200}`)
}

func (a *app) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...)
}

func certificate(t *testing.T) *tls.Certificate {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	defer s.Close()
	return &s.TLS.Certificates[0]
}

// serve runs the gateway of the example policy over HTTP/3.
func serve(t *testing.T, a *app, maxConns int) string {
	t.Helper()
	fixed, err := enforce.NewFixed("workshop", "production", examples.Workshop("target"), budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(a)
	t.Cleanup(backend.Close)
	gw := &gateway.Gateway{Source: fixed, Scheme: "https", Backends: map[string]gateway.Backend{"shop-web": {URL: backend.URL}, "orders-api": {URL: backend.URL}},
		Auth: authn.Static{"tok-c77": {Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}}}}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	cert := certificate(t)
	run, err := Listen(run.HTTP3{Listen: addr, Certificate: func() *tls.Certificate { return cert },
		Limits: &gateway.Listener{MaxHeaderBytes: 4096, MaxConns: maxConns}, Handler: gw, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-ended:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(15 * time.Second):
			t.Error("the server did not stop")
		}
	})
	return addr
}

func client(t *testing.T) *qhttp3.Transport {
	tr := &qhttp3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { tr.Close() })
	return tr
}

func send(tr *qhttp3.Transport, method, addr, path, body string, header map[string]string) (*http.Response, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var rd io.Reader
	if body != "" {
		// A type http.NewRequest does not know: the length is not announced.
		rd = io.MultiReader(strings.NewReader(body))
	}
	req, _ := http.NewRequestWithContext(ctx, method, "https://"+addr+path, rd)
	req.Host = host
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

func TestTheGatewayAnswersOverHTTP3(t *testing.T) {
	a := &app{}
	addr := serve(t, a, 64)
	tr := client(t)
	resp, body, err := send(tr, "GET", addr, "/products/A-1", "", nil)
	if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != 3 || !strings.Contains(body, `"price":1200`) {
		t.Fatal(resp, body, err)
	}
	if got := resp.Header.Get("Alt-Svc"); got != "" {
		t.Errorf("the application sent clients to %s", got)
	}
	json := map[string]string{"Content-Type": "application/json", "Authorization": "Bearer tok-c77"}
	if resp, body, err := send(tr, "POST", addr, "/cart/items", `{"sku":"MF-1","qty":2}`, json); err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, body, err)
	}
	if got := a.requests(); len(got) != 2 || got[0] != "GET /products/A-1 " || got[1] != `POST /cart/items {"sku":"MF-1","qty":2}` {
		t.Errorf("the application saw %q", got)
	}
	for _, c := range []struct {
		method, path, body string
		header             map[string]string
		status             int
	}{
		{"GET", "/admin", "", nil, 404},
		{"POST", "/cart/items", `{"sku":"MF-1","qty":2}`, map[string]string{"Content-Type": "application/json"}, 401},
		{"POST", "/cart/items", `{"sku":"MF-1","qty":2,"admin":true}`, json, 422},
		{"GET", "/products/A-1", "x", nil, 400},
	} {
		resp, body, err := send(tr, c.method, addr, c.path, c.body, c.header)
		if err != nil || resp.StatusCode != c.status {
			t.Errorf("%s %s: %v %s %v, want %d", c.method, c.path, resp, body, err, c.status)
		} else if resp.Header.Get("Connection") != "" {
			t.Errorf("%s %s: a header of HTTP/1.1 in the answer", c.method, c.path)
		}
	}
	if n := len(a.requests()); n != 2 {
		t.Errorf("%d requests reached the application", n)
	}
}

type field struct{ name, value string }

func dial(t *testing.T, addr string) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseWithError(0, "") })
	s, err := c.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	s.Write([]byte{0, 4, 0}) // the control stream with empty settings
	return c
}

func frame(typ uint64, payload []byte) []byte {
	return append(quicvarint.Append(quicvarint.Append(nil, typ), uint64(len(payload))), payload...)
}

// raw sends one request as frames no HTTP library would agree to write.
// Status 0 means the stream was ended without an answer.
func raw(t *testing.T, addr string, fields []field, body string) (int, string) {
	t.Helper()
	c := dial(t, addr)
	s, err := c.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	for _, f := range fields {
		enc.WriteField(qpack.HeaderField{Name: f.name, Value: f.value})
	}
	s.Write(frame(1, block.Bytes()))
	if body != "" {
		s.Write(frame(0, []byte(body)))
	}
	s.Close()
	s.SetReadDeadline(time.Now().Add(5 * time.Second))
	r, status, got := quicvarint.NewReader(s), 0, ""
	for {
		typ, err := quicvarint.Read(r)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Error("no answer and no end")
			}
			break
		}
		n, _ := quicvarint.Read(r)
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			break
		}
		switch typ {
		case 0:
			got += string(p)
		case 1:
			next := qpack.NewDecoder().Decode(p)
			for {
				f, err := next()
				if err != nil {
					break
				}
				if f.Name == ":status" {
					status, _ = strconv.Atoi(f.Value)
				}
			}
		}
	}
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	json.Unmarshal([]byte(got), &e)
	return status, e.Error.Code
}

func TestHTTP3IsJudgedLikeHTTP1(t *testing.T) {
	a := &app{}
	addr := serve(t, a, 64)
	req := func(method, path, authority string, extra ...field) []field {
		return append([]field{{":method", method}, {":scheme", "https"}, {":path", path}, {":authority", authority}}, extra...)
	}
	get := func(path string, extra ...field) []field { return req("GET", path, host, extra...) }
	if status, code := raw(t, addr, get("/products/A-1"), ""); status != 200 {
		t.Fatalf("a plain request: %d %s", status, code)
	}
	for _, c := range []struct {
		name   string
		fields []field
		body   string
		code   string // empty: the library may end it before the gateway
	}{
		{"dot segments", get("/products/../admin"), "", gateway.CodePath},
		{"encoded separator", get("/products%2fA-1"), "", gateway.CodePath},
		{"double encoding", get("/products/%252e"), "", gateway.CodePath},
		{"empty segment", get("//products/A-1"), "", gateway.CodePath},
		{"absolute target", get("https://" + host + "/products/A-1"), "", ""},
		{"space in the path", get("/products/A-1 HTTP/1.1"), "", ""},
		{"line end in the path", get("/products/A-1\r\nX: y"), "", ""},
		{"line end in a header", get("/products/A-1", field{"x-a", "b\r\nx-c: d"}), "", ""},
		{"two hosts", get("/products/A-1", field{"host", "admin.workshop.example"}), "", ""},
		{"no host", []field{{":method", "GET"}, {":scheme", "https"}, {":path", "/products/A-1"}}, "", ""},
		{"list of hosts", req("GET", "/products/A-1", host+",other"), "", ""},
		{"credentials in the host", req("GET", "/products/A-1", "a@"+host), "", ""},
		{"method override", get("/products/A-1", field{"x-http-method-override", "DELETE"}), "", gateway.CodeOverride},
		{"original url", get("/products/A-1", field{"x-original-url", "/admin"}), "", gateway.CodeOverride},
		{"unknown method", req("TRACE", "/products/A-1", host), "", gateway.CodeMethod},
		{"tunnel", []field{{":method", "CONNECT"}, {":authority", "10.0.4.12:5432"}}, "", ""},
		{"WebSocket", req("CONNECT", "/ws/orders", host, field{":protocol", "websocket"}), "", ""},
		{"body on a read", get("/products/A-1"), "x", ""},
		{"two lengths", req("POST", "/cart/items", host, field{"content-length", "2"}, field{"content-length", "3"}), "{}", ""},
		{"length that is not the body's", req("POST", "/cart/items", host, field{"content-length", "9"}), "{}", ""},
		{"transfer coding", req("POST", "/cart/items", host, field{"transfer-encoding", "chunked"}), "{}", ""},
		{"trailers", req("POST", "/cart/items", host, field{"trailer", "x-a"}), "{}", ""},
		{"upper case name", get("/products/A-1", field{"X-A", "b"}), "", ""},
		{"large headers", get("/products/A-1", field{"x-a", strings.Repeat("a", 4200)}), "", gateway.CodeHeadTooLarge},
		{"very large headers", get("/products/A-1", field{"x-a", strings.Repeat("a", 20000)}), "", ""},
	} {
		status, code := raw(t, addr, c.fields, c.body)
		if status != 0 && status < 400 || c.code != "" && code != c.code {
			t.Errorf("%s: %d %q, want %q", c.name, status, code, c.code)
		}
	}
	if got := a.requests(); len(got) != 1 {
		t.Errorf("reached the application: %q", got[1:])
	}
}

func TestConnectionsAndRequestsShareOneLimit(t *testing.T) {
	a := &app{hold: make(chan struct{}), in: make(chan struct{}, 16)}
	addr := serve(t, a, 3)
	tr := client(t)
	results := make(chan int, 16)
	get := func() {
		resp, _, err := send(tr, "GET", addr, "/products/A-1", "", nil)
		if err != nil {
			t.Error(err)
			results <- 0
			return
		}
		results <- resp.StatusCode
	}
	for i := range 3 { // one place is the connection's, two more are free
		go get()
		select {
		case <-a.in:
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d did not get in", i+1)
		}
	}
	get()
	if got := <-results; got != http.StatusServiceUnavailable {
		t.Errorf("the request over the limit: %d", got)
	}
	if _, _, err := send(client(t), "GET", addr, "/products/A-1", "", nil); err == nil {
		t.Error("a connection over the limit")
	}
	close(a.hold)
	for range 3 {
		if got := <-results; got != 200 {
			t.Errorf("a request within the limit: %d", got)
		}
	}
	tr.Close()
	// The places come back, that of the refused connection too.
	for range 4 {
		one := &qhttp3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		var err error
		for begin := time.Now(); time.Since(begin) < 5*time.Second; time.Sleep(50 * time.Millisecond) {
			go func() {
				select {
				case <-a.in:
				case <-time.After(time.Second):
				}
			}()
			if _, _, err = send(one, "GET", addr, "/products/A-1", "", nil); err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("places were not given back: %v", err)
		}
		one.Close()
	}
}

// A request that never ends its head, and a connection that says nothing, do
// not hold their place for ever, even if the client keeps the line busy.
func TestAHeadThatDoesNotEndIsGivenUp(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the timeout")
	}
	addr := serve(t, &app{}, 64)
	c := dial(t, addr)
	s, err := c.OpenStreamSync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s.Write([]byte{1, 0x44, 0, 0, 0}) // a head of 1024 bytes, of which three come
	begin := time.Now()
	s.SetReadDeadline(begin.Add(headTimeout + 5*time.Second))
	_, err = s.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Errorf("after %v the stream was still held: %v", time.Since(begin), err)
	}
}

// What was sent before the handshake ended could be a recording.
func TestEarlyDataIsNotTaken(t *testing.T) {
	a := &app{}
	addr := serve(t, a, 64)
	cache := tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		tr := &qhttp3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ClientSessionCache: cache}}
		var used bool
		tr.Dial = func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			conn, err := quic.DialAddrEarly(ctx, addr, tc, qc)
			if err == nil {
				<-conn.HandshakeComplete()
				used = conn.ConnectionState().Used0RTT
				if i == 1 && !conn.ConnectionState().TLS.DidResume {
					t.Error("the session was not resumed, so this proves nothing")
				}
			}
			return conn, err
		}
		if resp, _, err := send(tr, "GET", addr, "/products/A-1", "", nil); err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		if used {
			t.Error("early data was taken")
		}
		time.Sleep(100 * time.Millisecond) // the ticket arrives
		tr.Close()
	}
}

// The program: one configuration, both sides, and clients that are told.
func TestTheProgramServesBothSides(t *testing.T) {
	dir := t.TempDir()
	stit := func(args ...string) {
		t.Helper()
		var out bytes.Buffer
		if code := cli.Main(args, &cli.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Getenv: func(k string) string { return map[string]string{"STIT_HOME": dir}[k] }, Now: time.Now}); code != 0 {
			t.Fatalf("stit %v: %s", args, out.String())
		}
	}
	at := func(p ...string) string { return filepath.Join(append([]string{dir}, p...)...) }
	stit("ca", "init", "--dir", at("ca"), "--trust-domain", "stit.test")
	stit("ca", "issue", "--ca-dir", at("ca"), "--out", at("gw"), "--ttl", "2h", "--role", "gateway", "--name", "gateway-1", "--tenant", "workshop", "--env", "production")
	stit("ca", "issue", "--ca-dir", at("ca"), "--out", at("pub"), "--ttl", "2h", "--role", "control", "--host", "127.0.0.1")
	stit("keys", "generate", "--dir", at("keys"), "--trust-domain", "stit.test", "--ca", at("ca", "ca.crt"))
	port := func() int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	public := port()
	file := at("gateway.yaml")
	os.WriteFile(file, fmt.Appendf(nil, `trustDomain: stit.test
tenant: workshop
environment: production
name: gateway-1
identity: {cert: %[1]s/gw/gateway.crt, key: %[1]s/gw/gateway.key, ca: %[1]s/gw/ca.crt}
control: {url: "https://127.0.0.1:%[2]d"}
trust: %[1]s/keys/trust.json
stateDir: %[1]s/state
listen: 127.0.0.1:%[3]d
tls: {cert: %[1]s/pub/control.crt, key: %[1]s/pub/control.key}
http3: {listen: "127.0.0.1:%[3]d", port: 443}
backends: {shop-web: {url: "http://127.0.0.1:1"}}
`, dir, port(), public), 0o600)
	var cfg config.Gateway
	if err := config.Load(file, &cfg); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if err := run.Gateway(t.Context(), &cfg, os.Getenv, log); err == nil || !strings.Contains(err.Error(), "stit-gateway-http3") {
		t.Fatalf("the program without HTTP/3: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- run.GatewayHTTP3(ctx, &cfg, os.Getenv, log, Listen) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	addr := fmt.Sprintf("127.0.0.1:%d", public)
	tcp := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var resp *http.Response
	var err error
	for range 100 {
		if resp, err = tcp.Get("https://" + addr + "/products/A-1"); err == nil {
			resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Without a control plane there is no policy, and both sides say so.
	if err != nil || resp.StatusCode != 503 || resp.Header.Get("Alt-Svc") != `h3=":443"; ma=86400` {
		t.Fatal(resp, err)
	}
	if resp, body, err := send(client(t), "GET", addr, "/products/A-1", "", nil); err != nil || resp.StatusCode != 503 || !strings.Contains(body, "policy_unavailable") {
		t.Fatal(resp, body, err)
	}
}

// Another implementation of QUIC and HTTP/3: that of curl.
func TestCurl(t *testing.T) {
	curl := os.Getenv("STIT_CURL")
	if curl == "" {
		curl = "curl"
	}
	if v, err := exec.Command(curl, "--version").Output(); err != nil || !bytes.Contains(v, []byte("HTTP3")) {
		t.Skip("curl does not speak HTTP/3; STIT_CURL can name one that does")
	}
	a := &app{}
	addr := serve(t, a, 64)
	get := func(args ...string) string {
		out, err := exec.Command(curl, append([]string{"--http3-only", "-sk", "--path-as-is", "--max-time", "10", "-H", "Host: " + host, "-w", " %{http_version} %{http_code}"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("curl %v: %v %s", args, err, out)
		}
		return string(out)
	}
	if out := get("https://" + addr + "/products/A-1"); !strings.HasSuffix(out, " 3 200") || !strings.Contains(out, `"price":1200`) {
		t.Error(out)
	}
	if out := get("https://" + addr + "/products/../admin"); !strings.HasSuffix(out, " 3 400") || !strings.Contains(out, gateway.CodePath) {
		t.Error(out)
	}
	if out := get("-H", "Authorization: Bearer tok-c77", "--json", `{"sku":"MF-1","qty":2}`, "https://"+addr+"/cart/items"); !strings.HasSuffix(out, " 3 200") {
		t.Error(out)
	}
	if got := a.requests(); len(got) != 2 {
		t.Errorf("the application saw %q", got)
	}
}
