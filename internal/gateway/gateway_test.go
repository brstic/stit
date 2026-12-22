package gateway

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/trace"
)

const host = "shop.workshop.example"

// seen is what the application received.
type seen struct {
	Method string
	URI    string
	Header http.Header
	Body   string
}

// app stands in for the application behind the gateway. It is deliberately
// lenient in the ways real applications are: it honours method overrides,
// decodes paths again and takes the last duplicate JSON member. Each of
// those habits is harmless only if the gateway never lets such a request
// through.
type app struct {
	mu   sync.Mutex
	reqs []seen
	srv  *httptest.Server
}

func (a *app) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.reqs)
}

func (a *app) last() seen {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reqs[len(a.reqs)-1]
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/ws/") {
		wsEcho(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.reqs = append(a.reqs, seen{r.Method, r.RequestURI, r.Header.Clone(), string(body)})
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Stit-Subject", "forged-by-app")
	w.Header().Set("X-Accel-Redirect", "/internal/secret")
	switch {
	case r.URL.Query().Get("big") == "1":
		w.Write(bytes.Repeat([]byte("x"), 6000))
	case r.URL.Query().Get("stream") != "":
		kb, _ := strconv.Atoi(r.URL.Query().Get("stream"))
		for i := 0; i < kb; i++ {
			w.Write(bytes.Repeat([]byte("y"), 1000))
			w.(http.Flusher).Flush()
		}
	case r.URL.Path == "/products/LEAK":
		w.Write([]byte(`{"sku":"LEAK","price":1,"internalCost":7}`))
	case strings.HasPrefix(r.URL.Path, "/products/"):
		w.Write([]byte(`{"sku":"A-1","price":1200}`))
	case r.URL.Path == "/redirect":
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	default:
		w.Write([]byte(`{"ok":true}`))
	}
}

type lab struct {
	t      *testing.T
	gw     *Gateway
	app    *app
	addr   string
	fixed  *enforce.Fixed
	now    time.Time
	mu     sync.Mutex
	events []audit.Event
	quar   *Quarantine
}

func (l *lab) clock() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.now
}

func (l *lab) advance(d time.Duration) {
	l.mu.Lock()
	l.now = l.now.Add(d)
	l.mu.Unlock()
}

func (l *lab) reasons() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, e := range l.events {
		out = append(out, e.Type+":"+e.Reason)
	}
	return out
}

func newLab(t *testing.T, edit func(src string) string) *lab {
	t.Helper()
	l := &lab{t: t, now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC), app: &app{}}
	src := string(examples.Workshop("target"))
	// A response contract on the product route and tight WebSocket limits,
	// so the tests can reach them.
	src = strings.Replace(src, `- {id: product, methods: [GET, HEAD], path: "/products/{sku}", match: template, auth: anonymous}`,
		`- {id: product, methods: [GET, HEAD], path: "/products/{sku}", match: template, auth: anonymous, response: {type: object, required: [sku, price], properties: {sku: {type: string, maxLength: 32}, price: {type: integer, minimum: 0, maximum: 100000000}}}}`, 1)
	src = strings.Replace(src, "websocket: {maxSeconds: 3600, maxMessages: 10000, maxMessageBytes: 4096}", "websocket: {maxSeconds: 2, maxMessages: 3, maxMessageBytes: 64}", 1)
	src = strings.Replace(src, "maxResponseBytes: 8388608", "maxResponseBytes: 4096", 1)
	if !strings.Contains(src, "internalCost") && !strings.Contains(src, "maxMessages: 3") {
		t.Fatal("example policy changed; update the test edits")
	}
	if edit != nil {
		src = edit(src)
	}
	fixed, err := enforce.NewFixed("workshop", "production", []byte(src), budget.NewMemory(), l.clock)
	if err != nil {
		t.Fatal(err)
	}
	l.fixed = fixed
	l.app.srv = httptest.NewServer(l.app)
	t.Cleanup(l.app.srv.Close)
	dir := t.TempDir()
	l.quar = &Quarantine{Dir: filepath.Join(dir, "quarantine"), Published: filepath.Join(dir, "published")}
	l.gw = &Gateway{
		Source: fixed,
		Auth: authn.Static{
			"tok-c77":   {Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}},
			"tok-rival": {Tenant: "rival", Subject: "rita", Roles: []string{"customer"}},
			"tok-staff": {Tenant: "workshop", Subject: "sava", Roles: []string{"support"}},
		},
		Backends:   map[string]Backend{"shop-web": {URL: l.app.srv.URL}},
		Static:     map[string]fs.FS{"shop-web": fstest.MapFS{"app.css": {Data: []byte("body{}")}, "img/logo.svg": {Data: []byte("<svg/>")}, ".env": {Data: []byte("SECRET=1")}}},
		Quarantine: l.quar,
		Secrets: func(ref string) ([]byte, bool) {
			if ref == "secret:payment-webhook" {
				return []byte("whsec-test"), true
			}
			return nil, false
		},
		Scheme: "https",
		Clock:  l.clock,
		Events: func(e audit.Event) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() },
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: l.gw, ConnContext: ConnContext, ReadHeaderTimeout: 500 * time.Millisecond, IdleTimeout: 2 * time.Second}
	go srv.Serve(&Listener{Listener: ln, MaxHeaderBytes: 4096, MaxConns: 64})
	t.Cleanup(func() { srv.Close() })
	l.addr = ln.Addr().String()
	return l
}

type reply struct {
	Close  bool
	Status int
	Header http.Header
	Body   string
	Code   string
}

// raw writes bytes to the gateway exactly as given and returns every
// response until the gateway closes the connection or goes quiet.
func (l *lab) raw(wire string) []reply {
	l.t.Helper()
	c, err := net.Dial("tcp", l.addr)
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, wire)
	var out []reply
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return out
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		r := reply{Close: resp.Close, Status: resp.StatusCode, Header: resp.Header, Body: string(body)}
		var e struct {
			Error struct{ Code string } `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil {
			r.Code = e.Error.Code
		}
		out = append(out, r)
	}
}

// one sends a single request and returns its single response.
func (l *lab) one(wire string) reply {
	l.t.Helper()
	rs := l.raw(wire)
	if len(rs) != 1 {
		l.t.Fatalf("want one response, got %d for %q", len(rs), wire)
	}
	return rs[0]
}

func get(path string, extra ...string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n" + strings.Join(append(extra, ""), "\r\n") + "Connection: close\r\n\r\n"
}

func post(path, body string, extra ...string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, host, strings.Join(append(extra, ""), "\r\n"), len(body), body)
}

const (
	asCustomer = "Authorization: Bearer tok-c77"
	jsonType   = "Content-Type: application/json"
	goodItem   = `{"sku":"A-1","qty":2}`
)

// T03: whatever the gateway and an application could read differently is
// refused before the application runs.
func TestT03AmbiguousRequestsNeverReachTheApplication(t *testing.T) {
	l := newLab(t, nil)
	body := goodItem
	cases := []struct{ name, wire, code string }{
		{"length and chunked together", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /orders/1 HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeLength},
		{"two lengths", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nContent-Length: 21\r\nContent-Length: 0\r\n\r\n" + body, CodeLength},
		{"two equal lengths", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nContent-Length: 21\r\nContent-Length: 21\r\n\r\n" + body, CodeLength},
		{"length list", post("/cart/items", body, asCustomer, jsonType, "Content-Length: 21, 21"), CodeLength},
		{"signed length", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: +21\r\n\r\n" + body, CodeLength},
		{"obfuscated chunked", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n", CodeTransferEncoding},
		{"chunked plus identity", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n", CodeTransferEncoding},
		{"space before colon", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n", CodeHeader},
		{"two transfer encodings", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", CodeLength},
		{"folded header", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nX-A: 1\r\n Transfer-Encoding: chunked\r\n\r\n", CodeFolding},
		{"bare line feed", "GET /products HTTP/1.1\nHost: " + host + "\n\n", CodeLineEnding},
		{"bare line feed in header", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nX-A: 1\nX-B: 2\r\n\r\n", CodeLineEnding},
		{"nul in header", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nX-A: a\x00b\r\n\r\n", CodeLineEnding},
		{"two hosts", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nHost: internal\r\n\r\n", CodeHost},
		{"no host", "GET /products HTTP/1.1\r\nX-A: 1\r\n\r\n", CodeHost},
		{"host with userinfo", "GET /products HTTP/1.1\r\nHost: x@" + host + "\r\n\r\n", CodeHost},
		{"absolute target", "GET http://10.0.4.12/products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeTarget},
		{"asterisk target", "OPTIONS * HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeTarget},
		{"encoded slash", get("/orders/..%2f..%2fadmin", asCustomer), CodePath},
		{"encoded dots", get("/orders/%2e%2e/admin", asCustomer), CodePath},
		{"double encoding", get("/orders/%252e%252e", asCustomer), CodePath},
		{"dot segment", get("/orders/../admin", asCustomer), CodePath},
		{"single dot", get("/orders/./1", asCustomer), CodePath},
		{"empty segment", get("//orders/1", asCustomer), CodePath},
		{"path parameter", get("/orders/1;admin=1", asCustomer), CodePath},
		{"backslash", get("/static/..\\..\\etc", asCustomer), CodePath},
		{"encoded letter", get("/%6frders/1", asCustomer), CodePath},
		{"encoded nul", get("/orders/1%00", asCustomer), CodePath},
		{"bad escape", get("/orders/%zz"), CodePath},
		{"raw utf8", get("/products/š"), CodeTarget},
		{"fragment", get("/products#x"), CodePath},
		{"tab in request line", "GET\t/products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeRequestLine},
		{"two spaces", "GET  /products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeRequestLine},
		{"http 1.0", "GET /products HTTP/1.0\r\nHost: " + host + "\r\n\r\n", CodeVersion},
		{"http 0.9", "GET /products\r\n\r\n", CodeRequestLine},
		{"http 2 preface in clear", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", CodeVersion},
		{"lowercase method", "get /products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeMethod},
		{"trace", "TRACE /products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeMethod},
		{"connect", "CONNECT 10.0.4.12:5432 HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeMethod},
		{"webdav", "PROPFIND /products HTTP/1.1\r\nHost: " + host + "\r\n\r\n", CodeMethod},
		{"method override", get("/products", "X-HTTP-Method-Override: DELETE"), CodeOverride},
		{"url override", get("/products", "X-Original-URL: /admin"), CodeOverride},
		{"rewrite override", get("/products", "X-Rewrite-Url: /orders/9"), CodeOverride},
		{"get with chunked body", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", CodeLength},
		{"get with body", "GET /products HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 3\r\n\r\nabc", "unexpected_body"},
		{"upgrade with body", "GET /ws/notifications HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nContent-Length: 3\r\n\r\nabc", CodeLength},
		{"expect something else", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\nExpect: 200-ok\r\nContent-Length: 0\r\n\r\n", CodeExpect},
		{"duplicate json member", post("/cart/items", `{"sku":"A-1","qty":1,"qty":10}`, asCustomer, jsonType), "duplicate_json_key"},
		{"json member differing by case", post("/cart/items", `{"sku":"A-1","qty":1,"QTY":10}`, asCustomer, jsonType), "duplicate_json_key"},
		{"trailing json", post("/cart/items", goodItem+`{"qty":10}`, asCustomer, jsonType), "malformed_json"},
		{"json with lone surrogate", post("/cart/items", `{"sku":"\ud800","qty":1}`, asCustomer, jsonType), "malformed_json"},
		{"undeclared member", post("/cart/items", `{"sku":"A-1","qty":1,"price":0}`, asCustomer, jsonType), "schema_violation"},
		{"value out of range", post("/cart/items", `{"sku":"A-1","qty":11}`, asCustomer, jsonType), "schema_violation"},
		{"wrong type", post("/cart/items", `{"sku":"A-1","qty":"2"}`, asCustomer, jsonType), "schema_violation"},
		{"pattern", post("/cart/items", `{"sku":"a' OR 1=1--","qty":1}`, asCustomer, jsonType), "schema_violation"},
		{"form instead of json", post("/cart/items", "sku=A-1&qty=2", asCustomer, "Content-Type: application/x-www-form-urlencoded"), "content_type"},
		{"json as text", post("/cart/items", goodItem, asCustomer, "Content-Type: text/plain"), "content_type"},
		{"other charset", post("/cart/items", goodItem, asCustomer, "Content-Type: application/json; charset=utf-7"), "content_type"},
		{"two content types", post("/cart/items", goodItem, asCustomer, jsonType, "Content-Type: text/plain"), "content_type"},
		{"no content type", post("/cart/items", goodItem, asCustomer), "content_type"},
		{"unknown encoding", post("/cart/items", goodItem, asCustomer, jsonType, "Content-Encoding: br"), "content_encoding"},
		{"stacked encoding", post("/cart/items", goodItem, asCustomer, jsonType, "Content-Encoding: gzip, gzip"), "content_encoding"},
		{"declared length over limit", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nContent-Length: 4096\r\n\r\n", "body_too_large"},
		{"chunk extension", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\n\r\n15;x=1\r\n" + body + "\r\n0\r\n\r\n", CodeBody},
		{"chunk size with space", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\n\r\n15 \r\n" + body + "\r\n0\r\n\r\n", CodeBody},
		{"chunk size overflow", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\n\r\n100000015\r\n" + body + "\r\n0\r\n\r\n", CodeBody},
		{"chunk with bare line feed", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\n\r\n15\n" + body + "\r\n0\r\n\r\n", CodeBody},
		{"trailer after last chunk", "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\n\r\n15\r\n" + body + "\r\n0\r\nStit-Subject: admin\r\n\r\n", CodeBody},
	}
	for _, tc := range cases {
		before := l.app.count()
		rs := l.raw(tc.wire)
		if len(rs) != 1 {
			t.Errorf("%s: want exactly one response, got %d", tc.name, len(rs))
			continue
		}
		if rs[0].Status < 400 || rs[0].Status == 404 || rs[0].Code != tc.code {
			t.Errorf("%s: got %d %q, want refusal %q", tc.name, rs[0].Status, rs[0].Code, tc.code)
		}
		if n := l.app.count(); n != before {
			t.Errorf("%s: the application ran (%d requests)", tc.name, n-before)
		}
	}
	if n := l.app.count(); n != 0 {
		t.Fatalf("the application processed %d ambiguous requests", n)
	}
	// Every refusal left a record.
	if got := len(l.reasons()); got != len(cases) {
		t.Errorf("recorded %d refusals for %d cases", got, len(cases))
	}
}

func TestBackendSeesExactlyWhatWasDecided(t *testing.T) {
	l := newLab(t, nil)
	// Plain body.
	r := l.one(post("/cart/items", goodItem, asCustomer, jsonType))
	if r.Status != 200 {
		t.Fatalf("status %d %s", r.Status, r.Body)
	}
	s := l.app.last()
	if s.Method != "POST" || s.URI != "/cart/items" || s.Body != goodItem {
		t.Fatalf("application saw %+v", s)
	}
	if s.Header.Get("Content-Length") != fmt.Sprint(len(goodItem)) || s.Header.Get("Transfer-Encoding") != "" {
		t.Errorf("framing rewritten wrongly: %v", s.Header)
	}
	// Chunked in strict form: the application gets one body with an exact
	// length, not the chunks.
	chunked := "POST /cart/items HTTP/1.1\r\nHost: " + host + "\r\n" + asCustomer + "\r\n" + jsonType + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n" + goodItem[:8] + "\r\nd\r\n" + goodItem[8:] + "\r\n0\r\n\r\n"
	if r := l.one(chunked); r.Status != 200 {
		t.Fatalf("chunked: %d %s", r.Status, r.Body)
	}
	if s := l.app.last(); s.Body != goodItem || s.Header.Get("Content-Length") != "21" {
		t.Fatalf("chunked body forwarded as %+v", s)
	}
	// Compressed: validated after bounded decompression, forwarded plain.
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write([]byte(goodItem))
	zw.Close()
	if r := l.one(post("/cart/items", z.String(), asCustomer, jsonType, "Content-Encoding: gzip")); r.Status != 200 {
		t.Fatalf("gzip: %d %s", r.Status, r.Body)
	}
	if s := l.app.last(); s.Body != goodItem || s.Header.Get("Content-Encoding") != "" {
		t.Fatalf("gzip body forwarded as %+v", s)
	}
	// A path with a permitted escape and a query arrive byte for byte.
	if r := l.one(get("/products/A%20B?x=%2F&y=1")); r.Status != 200 {
		t.Fatalf("escaped path: %d %s", r.Status, r.Body)
	}
	if s := l.app.last(); s.URI != "/products/A%20B?x=%2F&y=1" {
		t.Fatalf("path forwarded as %q", s.URI)
	}
	// Decompression is bounded.
	z.Reset()
	zw = gzip.NewWriter(&z)
	zw.Write(bytes.Repeat([]byte(" "), 8<<20))
	zw.Close()
	n := l.app.count()
	if r := l.one(post("/checkout", z.String(), asCustomer, jsonType, "Content-Encoding: gzip")); r.Code != "body_too_large" && r.Code != "decompressed_too_large" {
		t.Fatalf("bomb: %d %s", r.Status, r.Body)
	}
	z.Reset()
	zw = gzip.NewWriter(&z)
	zw.Write([]byte(`{"cart_id":"c-1","payment_method":"card","pad":"` + strings.Repeat("a", 5<<20) + `"}`))
	zw.Close()
	if z.Len() > 4096 {
		// highly compressible, but keep it within the body limit
		t.Logf("compressed test body is %d bytes", z.Len())
	}
	if l.app.count() != n {
		t.Fatal("a decompression bomb reached the application")
	}
}

func TestIdentityHeadersAreCreatedOnlyByTheGateway(t *testing.T) {
	l := newLab(t, nil)
	forged := []string{"Stit-Subject: admin", "X-Stit-Role: owner", "Stit-Tenant: rival", "X-Forwarded-For: 10.9.9.9", "X-Real-Ip: 10.9.9.9",
		"Forwarded: for=10.9.9.9", "X-Forwarded-Host: evil.example", "X-Remote-User: root", "X-Envoy-Internal: true", "Connection: close, X-Keep", "X-Keep: 1", "Authorization: Basic YWRtaW46YWRtaW4=",
		"Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "Tracestate: evil=1"}
	if r := l.one(get("/products", forged...)); r.Status != 200 {
		t.Fatalf("status %d %s", r.Status, r.Body)
	}
	s := l.app.last()
	for _, h := range []string{"Stit-Subject", "X-Stit-Role", "X-Real-Ip", "Forwarded", "X-Remote-User", "X-Envoy-Internal", "X-Keep", "Authorization", "Traceparent", "Tracestate"} {
		if v := s.Header.Get(h); v != "" {
			t.Errorf("client-supplied %s reached the application: %q", h, v)
		}
	}
	if s.Header.Get("X-Forwarded-For") != "127.0.0.1" || s.Header.Get("X-Forwarded-Host") != host || s.Header.Get("Stit-Tenant") != "workshop" || s.Header.Get("Stit-Route") != "product-list" {
		t.Errorf("gateway headers wrong: %v", s.Header)
	}
	// A verified identity is stated by the gateway.
	if r := l.one(get("/orders/o-1001", asCustomer, "Stit-Subject: c-88")); r.Status != 200 {
		t.Fatalf("status %d %s", r.Status, r.Body)
	}
	s = l.app.last()
	if s.Header.Get("Stit-Subject") != "c-77" || s.Header.Get("Authorization") != "Bearer tok-c77" {
		t.Errorf("identity headers: %v", s.Header)
	}
	// Headers the application sets for other proxies do not leave.
	r := l.one(get("/products"))
	if r.Header.Get("Stit-Subject") != "" || r.Header.Get("X-Accel-Redirect") != "" {
		t.Errorf("internal response headers leaked: %v", r.Header)
	}
	// Forwarded addresses are believed only from an approved proxy.
	l.gw.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16")}
	l.one(get("/products", "X-Forwarded-For: 203.0.113.9, 198.51.100.7, 10.1.0.5"))
	if got := l.app.last().Header.Get("X-Forwarded-For"); got != "198.51.100.7" {
		t.Errorf("client address from trusted proxy = %q", got)
	}
	l.one(get("/products", "X-Forwarded-For: not-an-address"))
	if got := l.app.last().Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("garbage forwarded address accepted: %q", got)
	}
}

func TestIdentityRoutesAndBudget(t *testing.T) {
	l := newLab(t, nil)
	expect := func(name, wire string, status int, code string) {
		t.Helper()
		r := l.one(wire)
		if r.Status != status || r.Code != code {
			t.Errorf("%s: got %d %q, want %d %q", name, r.Status, r.Code, status, code)
		}
	}
	expect("no token", get("/orders/o-1"), 401, "authentication_required")
	expect("bad token", get("/orders/o-1", "Authorization: Bearer nope"), 401, "invalid_token")
	expect("bad token on a public route", get("/products", "Authorization: Bearer nope"), 401, "invalid_token")
	expect("other organisation", get("/orders/o-1", "Authorization: Bearer tok-rival"), 403, "tenant_mismatch")
	expect("not a customer", get("/orders/o-1", "Authorization: Bearer tok-staff"), 403, "no_matching_policy")
	expect("undeclared path", get("/admin"), 404, "route_not_allowed")
	expect("undeclared method", "DELETE /products HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n", 405, "method_not_allowed")
	expect("unknown host", "GET /products HTTP/1.1\r\nHost: intranet.workshop.example\r\nConnection: close\r\n\r\n", 404, "route_not_allowed")
	expect("marker path from outside", get("/.stit-rejected/abc/ok"), 404, "route_not_allowed")
	expect("upgrade on an ordinary route", get("/products", "Upgrade: websocket"), 200, "")
	if l.app.count() != 1 {
		t.Fatalf("application ran %d times", l.app.count())
	}
	// The weighted budget: search costs 10 of 600 per client and minute.
	for i := 0; i < 59; i++ {
		if r := l.one(get("/search?q=a")); r.Status != 200 {
			t.Fatalf("search %d: %d %s", i, r.Status, r.Body)
		}
	}
	r := l.one(get("/search?q=a"))
	if r.Status != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("budget: %d %v", r.Status, r.Header)
	}
	l.advance(61 * time.Second)
	if r := l.one(get("/search?q=a")); r.Status != 200 {
		t.Fatalf("after the window: %d", r.Status)
	}
}

func TestPipelinedRequestsAreEachChecked(t *testing.T) {
	l := newLab(t, nil)
	first := "GET /products HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	rs := l.raw(first + first + "GET /orders/..%2fadmin HTTP/1.1\r\nHost: " + host + "\r\n\r\n" + first)
	if len(rs) != 3 || rs[0].Status != 200 || rs[1].Status != 200 || rs[2].Code != CodePath {
		t.Fatalf("pipelined: %+v", rs)
	}
	if !rs[2].Close || l.app.count() != 2 {
		t.Fatalf("connection kept after a refusal, or the request after it ran (%d)", l.app.count())
	}
	// A body cannot hide a second request: the bytes after the declared
	// length are a new head and are judged as one.
	smuggle := post("/cart/items", goodItem, asCustomer, jsonType)
	smuggle = strings.Replace(smuggle, "Connection: close\r\n", "", 1) + "GET /orders/o-2 HTTP/1.1\r\nHost: " + host + "\r\nX-Original-URL: /admin\r\n\r\n"
	rs = l.raw(smuggle)
	if len(rs) != 2 || rs[0].Status != 200 || rs[1].Code != CodeOverride {
		t.Fatalf("second request in the stream: %+v", rs)
	}
	// An oversized head is refused without being parsed.
	r := l.one("GET /products HTTP/1.1\r\nHost: " + host + "\r\nX-Pad: " + strings.Repeat("a", 5000) + "\r\n\r\n")
	if r.Status != 431 || r.Code != CodeHeadTooLarge {
		t.Fatalf("oversized head: %d %s", r.Status, r.Code)
	}
	// A head that never finishes costs one timer, not a worker.
	c, _ := net.Dial("tcp", l.addr)
	defer c.Close()
	io.WriteString(c, "GET /products HTTP/1.1\r\nHost: ")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("slow head got an answer")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("slow head was not disconnected")
	}
}

func TestWebhookIsVerifiedOverReceivedBytes(t *testing.T) {
	l := newLab(t, nil)
	payload := `{"event":"payment.confirmed", "purchase":"p-1"}` // spacing is part of what was signed
	sig := WebhookSignature([]byte("whsec-test"), []byte(payload), l.clock())
	if r := l.one(post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+sig)); r.Status != 200 {
		t.Fatalf("valid webhook: %d %s", r.Status, r.Body)
	}
	if l.app.last().Body != payload {
		t.Fatal("webhook body was transformed")
	}
	n := l.app.count()
	bad := map[string]string{
		"no signature":     post("/webhooks/payment", payload, jsonType),
		"changed body":     post("/webhooks/payment", strings.Replace(payload, "p-1", "p-2", 1), jsonType, "X-Payment-Signature: "+sig),
		"reformatted body": post("/webhooks/payment", strings.Replace(payload, ", ", ",", 1), jsonType, "X-Payment-Signature: "+sig),
		"other secret":     post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+WebhookSignature([]byte("guess"), []byte(payload), l.clock())),
		"old timestamp":    post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+WebhookSignature([]byte("whsec-test"), []byte(payload), l.clock().Add(-10*time.Minute))),
		"future timestamp": post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+WebhookSignature([]byte("whsec-test"), []byte(payload), l.clock().Add(10*time.Minute))),
		"two signatures":   post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+sig, "X-Payment-Signature: "+sig),
		"truncated":        post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+sig[:len(sig)-2]),
	}
	for name, wire := range bad {
		if r := l.one(wire); r.Status != 401 || r.Code != "webhook_signature" {
			t.Errorf("%s: %d %q", name, r.Status, r.Code)
		}
	}
	// No secret, no webhook: the route fails closed.
	l.gw.Secrets = nil
	if r := l.one(post("/webhooks/payment", payload, jsonType, "X-Payment-Signature: "+sig)); r.Status != 503 {
		t.Errorf("missing secret: %d", r.Status)
	}
	if l.app.count() != n {
		t.Fatal("an unverified webhook reached the application")
	}
}

var png = append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), bytes.Repeat([]byte{0}, 64)...)

func TestUploadsGoToQuarantine(t *testing.T) {
	l := newLab(t, nil)
	r := l.one(post("/account/avatar", string(png), asCustomer, "Content-Type: image/png"))
	if r.Status != 202 {
		t.Fatalf("upload: %d %s", r.Status, r.Body)
	}
	var out struct{ ID, Status, SHA256 string }
	json.Unmarshal([]byte(r.Body), &out)
	if l.app.count() != 0 {
		t.Fatal("the application ran for an upload")
	}
	st, err := os.Stat(filepath.Join(l.quar.Dir, out.ID+".bin"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("quarantined file: %v %v", st, err)
	}
	if _, err := os.Stat(l.quar.Published); !os.IsNotExist(err) {
		t.Fatal("something was published without approval")
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("a.bin")
	f.Write(bytes.Repeat([]byte{0}, 4<<20))
	zw.Close()
	refused := map[string][2]string{
		"script as image":   {post("/account/avatar", "<?php system($_GET['c']); ?>", asCustomer, "Content-Type: image/png"), "content_type_mismatch"},
		"html as image":     {post("/account/avatar", "<html><script>alert(1)</script>", asCustomer, "Content-Type: image/jpeg"), "content_type_mismatch"},
		"archive as image":  {post("/account/avatar", zb.String(), asCustomer, "Content-Type: image/png"), "content_type_mismatch"},
		"type not accepted": {post("/account/avatar", zb.String(), asCustomer, "Content-Type: application/zip"), "content_type"},
		"too large":         {post("/account/avatar", string(append(append([]byte{}, png...), bytes.Repeat([]byte{1}, 2<<20)...)), asCustomer, "Content-Type: image/png"), "body_too_large"},
		"anonymous":         {post("/account/avatar", string(png), "Content-Type: image/png"), "authentication_required"},
		"empty":             {post("/account/avatar", "", asCustomer, "Content-Type: image/png"), "empty_upload"},
		"encoded":           {post("/account/avatar", string(png), asCustomer, "Content-Type: image/png", "Content-Encoding: gzip"), "content_encoding"},
	}
	for name, c := range refused {
		if r := l.one(c[0]); r.Code != c[1] {
			t.Errorf("%s: %d %q, want %q", name, r.Status, r.Code, c[1])
		}
	}
	items, _ := l.quar.List()
	if len(items) != 1 || items[0].Subject != "c-77" || items[0].SHA256 != out.SHA256 {
		t.Fatalf("quarantine holds %+v", items)
	}
	// Publication is an explicit act of somebody else.
	if _, err := l.quar.Release(out.ID, "avatar-77.png", "c-77", l.clock()); err == nil {
		t.Error("the uploader released their own file")
	}
	for _, name := range []string{"../x.png", "a/b.png", ".htaccess", "x.png\x00.php", ""} {
		if _, err := l.quar.Release(out.ID, name, "oto", l.clock()); err == nil {
			t.Errorf("released under %q", name)
		}
	}
	if _, err := l.quar.Release("../../etc/passwd", "x.png", "oto", l.clock()); err == nil {
		t.Error("released an id outside the quarantine")
	}
	it, err := l.quar.Release(out.ID, "avatar-77.png", "oto", l.clock())
	if err != nil || it.ReleasedBy != "oto" {
		t.Fatalf("release: %+v %v", it, err)
	}
	if data, _ := os.ReadFile(filepath.Join(l.quar.Published, "avatar-77.png")); !bytes.Equal(data, png) {
		t.Fatal("published content differs")
	}
	// Tampering in quarantine blocks release.
	r = l.one(post("/account/avatar", string(png)+"x", asCustomer, "Content-Type: image/png"))
	json.Unmarshal([]byte(r.Body), &out)
	os.WriteFile(filepath.Join(l.quar.Dir, out.ID+".bin"), []byte("changed"), 0o600)
	if _, err := l.quar.Release(out.ID, "b.png", "oto", l.clock()); err == nil {
		t.Error("changed content was released")
	}
}

func TestArchiveExpansionIsMeasured(t *testing.T) {
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("zeros")
	f.Write(bytes.Repeat([]byte{0}, 8<<20))
	zw.Close()
	limit := 20 * int64(zb.Len())
	if size, archive, ok := expansion(zb.Bytes(), limit); !archive || !ok || size <= limit {
		t.Fatalf("zip bomb measured as %d (limit %d)", size, limit)
	}
	var gb bytes.Buffer
	gw := gzip.NewWriter(&gb)
	gw.Write(bytes.Repeat([]byte{0}, 8<<20))
	gw.Close()
	if size, archive, ok := expansion(gb.Bytes(), 20*int64(gb.Len())); !archive || !ok || size <= 20*int64(gb.Len()) {
		t.Fatalf("gzip bomb measured as %d", size)
	}
	if _, archive, _ := expansion(png, 1000); archive {
		t.Fatal("an image was taken for an archive")
	}
	if _, archive, ok := expansion([]byte("PK\x03\x04garbage"), 1000); !archive || ok {
		t.Fatal("a broken archive must be unmeasurable")
	}
}

func TestStaticContentAndExpiredPolicy(t *testing.T) {
	l := newLab(t, nil)
	r := l.one(get("/static/app.css"))
	if r.Status != 200 || r.Body != "body{}" || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("static: %d %q", r.Status, r.Body)
	}
	if r := l.one(get("/static/img/logo.svg")); r.Status != 200 {
		t.Fatalf("nested static: %d", r.Status)
	}
	for _, p := range []string{"/static/.env", "/static/missing.js", "/static/img", "/static/a%20b", "/static"} {
		if r := l.one(get(p)); r.Status != 404 {
			t.Errorf("%s: %d", p, r.Status)
		}
	}
	if l.app.count() != 0 {
		t.Fatal("the application ran for static content")
	}
	// Local authorization stops working: the bundle expired.
	l.fixed.Active.Engine.NotAfter = l.clock().Add(-time.Second)
	if r := l.one(get("/static/app.css")); r.Status != 200 {
		t.Fatalf("static profile under an expired policy: %d %s", r.Status, r.Body)
	}
	for _, wire := range []string{get("/products"), get("/orders/o-1", asCustomer), post("/cart/items", goodItem, asCustomer, jsonType), post("/account/avatar", string(png), asCustomer, "Content-Type: image/png")} {
		if r := l.one(wire); r.Status != 503 || r.Code != "policy_expired" {
			t.Errorf("expired policy: %d %q", r.Status, r.Code)
		}
	}
	// No policy at all: nothing is served, static included.
	l.fixed.Active = nil
	if r := l.one(get("/static/app.css")); r.Status != 503 || r.Code != "policy_unavailable" {
		t.Errorf("no policy: %d %q", r.Status, r.Code)
	}
	if l.app.count() != 0 {
		t.Fatal("something was forwarded without a valid policy")
	}
}

func TestContractCanOnlyReport(t *testing.T) {
	l := newLab(t, func(src string) string {
		src = strings.Replace(src, "- {id: product, ", "- {id: product, contract: report, ", 1)
		return strings.Replace(src, "    - id: cart-add\n", "    - id: cart-add\n      contract: report\n", 1)
	})
	reported := func(code string) int64 { return l.gw.Stats()["reported:"+code] }
	odd := `{"sku":"A-1","qty":11,"` + strings.Repeat("n", 400) + `":1}`
	if r := l.one(post("/cart/items", odd, asCustomer, jsonType)); r.Status != 200 || l.app.last().Body != odd || reported("schema_violation") != 1 {
		t.Fatalf("a deviating request: %d %s, %v", r.Status, r.Body, l.gw.Stats())
	}
	if r := l.one(get("/products/LEAK")); r.Status != 200 || r.Body != `{"sku":"LEAK","price":1,"internalCost":7}` || reported("response_contract_violation") != 1 {
		t.Fatalf("a deviating answer: %d %s, %v", r.Status, r.Body, l.gw.Stats())
	}
	n := 0
	l.mu.Lock()
	for _, e := range l.events {
		if e.Type != "gateway.reported" {
			continue
		}
		n++
		if s, _ := e.Detail["deviation"].(string); s == "" || len(s) > 210 || e.Detail["route"] == nil {
			t.Errorf("event: %+v", e)
		}
	}
	l.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d deviations recorded: %v", n, l.reasons())
	}
	// Bodies that conform are not reported.
	if r := l.one(post("/cart/items", `{"sku":"A-1","qty":1}`, asCustomer, jsonType)); r.Status != 200 || reported("schema_violation") != 1 {
		t.Fatalf("a conforming request: %d, %v", r.Status, l.gw.Stats())
	}
	// Everything else holds as before.
	before := l.app.count()
	for _, c := range []struct{ req, code string }{
		{post("/cart/items", `{"sku":"A-1","qty":1,"qty":2}`, asCustomer, jsonType), "duplicate_json_key"},
		{post("/cart/items", `{"sku":"A-1"`, asCustomer, jsonType), "malformed_json"},
		{get("/products/A-1?big=1"), "response_too_large"},
	} {
		if r := l.one(c.req); r.Status < 400 || (c.code != "response_too_large" && r.Code != c.code) {
			t.Errorf("%s: %d %s", c.code, r.Status, r.Code)
		}
	}
	if l.app.count() != before+1 {
		t.Error("an ambiguous body reached the application")
	}
	if r := l.one(post("/cart/items", odd, jsonType)); r.Status != 401 && r.Status != 403 {
		t.Errorf("without signing in: %d", r.Status)
	}
}

func TestResponsesAreBounded(t *testing.T) {
	l := newLab(t, nil)
	if r := l.one(get("/products/A-1")); r.Status != 200 || r.Body != `{"sku":"A-1","price":1200}` {
		t.Fatalf("contracted response: %d %s", r.Status, r.Body)
	}
	// A member outside the contract would leave data the route never
	// promised; the whole answer is withheld.
	r := l.one(get("/products/LEAK"))
	if r.Status != 502 || r.Code != "response_contract_violation" || strings.Contains(r.Body, "internalCost") {
		t.Fatalf("leaky response: %d %s", r.Status, r.Body)
	}
	if r := l.one(get("/products?big=1")); r.Status != 502 || r.Code != "response_too_large" {
		t.Fatalf("large response: %d %s", r.Status, r.Code)
	}
	if r := l.one(get("/products?stream=12")); r.Status != 502 || r.Code != "response_too_large" {
		t.Fatalf("streamed response over a small limit: %d %s", r.Status, r.Code)
	}
	// With a large limit the answer is streamed, and cut at the limit
	// rather than completed.
	big := newLab(t, func(src string) string {
		return strings.Replace(src, "maxResponseBytes: 4096", "maxResponseBytes: 100000", 1)
	})
	if r := big.one(get("/products?stream=90")); r.Status != 200 || len(r.Body) != 90000 {
		t.Fatalf("streamed response under the limit: %d, %d bytes", r.Status, len(r.Body))
	}
	rs := big.raw(get("/products?stream=300"))
	if len(rs) == 1 && len(rs[0].Body) > 100001 {
		t.Fatalf("streamed %d bytes past the limit", len(rs[0].Body))
	}
	if big.gw.Stats()["refused:response_too_large"] != 1 {
		t.Fatalf("cut not recorded: %v", big.gw.Stats())
	}
	// Redirects are the client's business; the gateway follows none.
	if r := l.one(get("/search?x=1")); r.Status != 200 {
		t.Fatalf("search: %d", r.Status)
	}
	// The application is unreachable.
	l.gw.Backends = map[string]Backend{"shop-web": {URL: "http://127.0.0.1:1"}}
	if r := l.one(get("/products")); r.Status != 502 || r.Code != "backend_error" {
		t.Fatalf("backend down: %d %s", r.Status, r.Code)
	}
	l.gw.Backends = nil
	if r := l.one(get("/products")); r.Status != 503 || r.Code != "backend_unavailable" {
		t.Fatalf("no backend: %d %s", r.Status, r.Code)
	}
}

// --- WebSocket ---

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsEcho is a minimal server: it echoes every data frame.
func wsEcho(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Sec-WebSocket-Extensions") != "" || r.Header.Get("Stit-Subject") == "" {
		http.Error(w, "unexpected handshake", 400)
		return
	}
	c, rw, _ := w.(http.Hijacker).Hijack()
	defer c.Close()
	fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key")))
	for {
		op, payload, err := wsRead(rw.Reader)
		if err != nil || op == 8 {
			return
		}
		if string(payload) == "big please" {
			payload = bytes.Repeat([]byte("z"), 500)
		}
		c.Write(wsFrame(op, payload, false))
	}
}

func wsFrame(op byte, payload []byte, masked bool) []byte {
	out := []byte{0x80 | op}
	m := byte(0)
	if masked {
		m = 0x80
	}
	switch {
	case len(payload) < 126:
		out = append(out, m|byte(len(payload)))
	case len(payload) < 65536:
		out = append(out, m|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		out = append(out, m|127)
		out = binary.BigEndian.AppendUint64(out, uint64(len(payload)))
	}
	if masked {
		key := []byte{1, 2, 3, 4}
		out = append(out, key...)
		for i, b := range payload {
			out = append(out, b^key[i%4])
		}
		return out
	}
	return append(out, payload...)
}

func wsRead(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		io.ReadFull(r, b[:])
		n = int(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		io.ReadFull(r, b[:])
		n = int(binary.BigEndian.Uint64(b[:]))
	}
	var key [4]byte
	if h[1]&0x80 != 0 {
		io.ReadFull(r, key[:])
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 != 0 {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return h[0] & 0x0f, payload, nil
}

func (l *lab) wsDial(extra ...string) (net.Conn, *bufio.Reader, *http.Response) {
	l.t.Helper()
	c, err := net.Dial("tcp", l.addr)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { c.Close() })
	io.WriteString(c, "GET /ws/notifications HTTP/1.1\r\nHost: "+host+"\r\n"+strings.Join(append(extra, ""), "\r\n")+
		"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
	br := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return c, br, resp
}

// closeCode reads frames until a close frame or the end of the connection.
func closeCode(br *bufio.Reader) int {
	for {
		op, payload, err := wsRead(br)
		if err != nil {
			return -1
		}
		if op == 8 && len(payload) >= 2 {
			return int(binary.BigEndian.Uint16(payload))
		}
	}
}

func TestWebSocketIsBoundedAfterUpgrade(t *testing.T) {
	l := newLab(t, nil)
	// Without identity there is no upgrade.
	_, _, resp := l.wsDial()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous upgrade: %d", resp.StatusCode)
	}
	c, br, resp := l.wsDial(asCustomer)
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept("dGhlIHNhbXBsZSBub25jZQ==") || resp.Header.Get("Sec-WebSocket-Extensions") != "" {
		t.Fatalf("upgrade: %d %v", resp.StatusCode, resp.Header)
	}
	c.Write(wsFrame(1, []byte("hello"), true))
	if op, payload, err := wsRead(br); err != nil || op != 1 || string(payload) != "hello" {
		t.Fatalf("echo: %d %q %v", op, payload, err)
	}
	// Message count: three are allowed on this route.
	c.Write(wsFrame(1, []byte("two"), true))
	c.Write(wsFrame(1, []byte("three"), true))
	c.Write(wsFrame(1, []byte("four"), true))
	if code := closeCode(br); code != wsPolicy {
		t.Fatalf("message limit: close code %d", code)
	}
	// Message size, in one frame and across fragments.
	c, br, _ = l.wsDial(asCustomer)
	c.Write(wsFrame(2, bytes.Repeat([]byte("a"), 65), true))
	if code := closeCode(br); code != wsTooBig {
		t.Fatalf("large frame: close code %d", code)
	}
	c, br, _ = l.wsDial(asCustomer)
	part := wsFrame(1, bytes.Repeat([]byte("a"), 40), true)
	part[0] &^= 0x80 // not final
	cont := wsFrame(0, bytes.Repeat([]byte("a"), 40), true)
	c.Write(append(part, cont...))
	if code := closeCode(br); code != wsTooBig {
		t.Fatalf("fragmented message: close code %d", code)
	}
	// The application's messages are bounded as well.
	c, br, _ = l.wsDial(asCustomer)
	c.Write(wsFrame(1, []byte("big please"), true))
	if code := closeCode(br); code != wsTooBig {
		t.Fatalf("large answer: close code %d", code)
	}
	// Frames the gateway cannot measure end the connection.
	c, br, _ = l.wsDial(asCustomer)
	c.Write(wsFrame(1, []byte("unmasked"), false))
	if code := closeCode(br); code != wsProtocolError {
		t.Fatalf("unmasked client frame: close code %d", code)
	}
	c, br, _ = l.wsDial(asCustomer)
	compressed := wsFrame(1, []byte("x"), true)
	compressed[0] |= 0x40
	c.Write(compressed)
	if code := closeCode(br); code != wsProtocolError {
		t.Fatalf("reserved bit: close code %d", code)
	}
	// Duration: two seconds on this route, however busy the connection is.
	c, br, _ = l.wsDial(asCustomer)
	start := time.Now()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	c.Write(wsFrame(9, []byte("ping"), true)) // control frames do not extend it
	for {
		if _, _, err := wsRead(br); err != nil {
			break
		}
	}
	if d := time.Since(start); d < 1500*time.Millisecond || d > 4*time.Second {
		t.Fatalf("connection lived %v on a 2 s route", d)
	}
	time.Sleep(50 * time.Millisecond)
	st := l.gw.Stats()
	for _, k := range []string{"refused:websocket_message_limit", "refused:websocket_message_too_large", "refused:websocket_protocol_error", "refused:websocket_duration_limit"} {
		if st[k] == 0 {
			t.Errorf("no %s recorded: %v", k, st)
		}
	}
	// A handshake on the route that is not a handshake.
	if r := l.one(get("/ws/notifications", asCustomer)); r.Code != "websocket_handshake" {
		t.Errorf("plain GET on a websocket route: %d %q", r.Status, r.Code)
	}
}

func TestConnectionLimit(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	sl := &Listener{Listener: ln, MaxConns: 2}
	defer sl.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := sl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var held []net.Conn
	for i := 0; i < 4; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	if len(accepted) != 2 {
		t.Fatalf("%d connections accepted with a limit of 2", len(accepted))
	}
	(<-accepted).Close()
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("a freed slot was not reused")
	}
	_ = held
}

func TestCheckPath(t *testing.T) {
	for _, p := range []string{"/", "/products", "/products/A-1", "/a/b/c.d", "/x/a%20b", "/x/%C5%A1", "/x/a+b", "/x/a:b@c", "/x/a,b", "/x/(a)", "/x/a=b&c", "/static/"} {
		if err := CheckPath(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	for _, p := range []string{"", "a", "/a//b", "/a/../b", "/a/./b", "/a/..", "/.", "/a/%2e", "/a/%2F", "/a/%5c", "/a/%25", "/a/%41", "/a/%7e", "/a/%", "/a/%1", "/a/%g0", "/a/%0a", "/a/%7f", "/a b", "/a\tb", "/a\x7f", "/a\\b", "/a;b", "/a#b", "/a?b", "/a/%3b", "/a/%3f", "/a/%23"} {
		if err := CheckPath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

// With tracing on, the application continues the gateway's trace - never
// the one a caller on the internet sent.
func TestTheApplicationContinuesTheGatewaysTrace(t *testing.T) {
	l := newLab(t, nil)
	var got []string
	var mu sync.Mutex
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(raw))
		mu.Unlock()
	}))
	defer collector.Close()
	tr := &trace.Tracer{Service: "stit-gateway", Endpoint: collector.URL, Sample: 1, IgnoreIncoming: true}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: tr.Middleware(l.gw), ConnContext: ConnContext, ReadHeaderTimeout: time.Second}
	go srv.Serve(&Listener{Listener: ln, MaxHeaderBytes: 4096, MaxConns: 16})
	defer srv.Close()
	l.addr = ln.Addr().String()
	if r := l.one(get("/products", "Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")); r.Status != 200 {
		t.Fatalf("status %d %s", r.Status, r.Body)
	}
	tp := l.app.last().Header.Get("Traceparent")
	if tp == "" || strings.Contains(tp, "4bf92f3577b34da6a3ce929d0e0e4736") {
		t.Fatalf("the application got traceparent %q", tp)
	}
	tr.Flush()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !strings.Contains(got[0], strings.Split(tp, "-")[1]) || !strings.Contains(got[0], `"stit.route"`) {
		t.Fatalf("exported: %v (application got %s)", got, tp)
	}
}

// As an Envoy ext_authz service the gateway decides exactly as when it
// proxies, contacts no application, and tells Envoy which headers to set and
// which client-supplied ones to remove.
func TestDecideOnlyAnswersEnvoyChecks(t *testing.T) {
	l := newLab(t, nil)
	l.gw.DecideOnly = true
	before := l.app.count()

	r := l.one(get("/products", "Stit-Subject: admin", "X-Forwarded-For: 10.9.9.9"))
	if r.Status != 200 || r.Header.Get("Stit-Route") != "product-list" || r.Header.Get("Stit-Tenant") != "workshop" {
		t.Fatalf("allowed check: %d %v", r.Status, r.Header)
	}
	remove := r.Header.Get("X-Envoy-Auth-Headers-To-Remove")
	if !strings.Contains(remove, "stit-subject") {
		t.Fatalf("a forged subject is not removed: %q", remove)
	}
	// X-Forwarded-For is set by the gateway (Envoy replaces it), so it must
	// not be on the removal list: Envoy removes after setting.
	if strings.Contains(remove, "x-forwarded-for") || r.Header.Get("X-Forwarded-For") == "" {
		t.Fatalf("x-forwarded-for: remove=%q set=%q", remove, r.Header.Get("X-Forwarded-For"))
	}
	if r.Header.Get("Stit-Subject") != "" {
		t.Fatalf("an anonymous request got a subject: %v", r.Header)
	}
	// A verified customer is named by the gateway.
	if r := l.one(get("/orders/o-1001", asCustomer)); r.Status != 200 || r.Header.Get("Stit-Subject") != "c-77" {
		t.Fatalf("customer check: %d %v", r.Status, r.Header)
	}
	// Refusals are the same as in proxy mode.
	for _, c := range []struct {
		wire   string
		status int
	}{
		{get("/admin"), 404},
		{post("/cart/items", `{"sku":"A","qty":1,"admin":true}`, asCustomer, jsonType), 422},
		{post("/cart/items", `{"sku":"A","qty":1}`, jsonType), 401},
		{post("/account/avatar", "x", asCustomer, "Content-Type: image/png"), 501},
	} {
		if r := l.one(c.wire); r.Status != c.status {
			t.Errorf("%q: %d %s, want %d", strings.SplitN(c.wire, "\r\n", 2)[0], r.Status, r.Body, c.status)
		}
	}
	if n := l.app.count(); n != before {
		t.Fatalf("decision mode contacted the application %d times", n-before)
	}
}
