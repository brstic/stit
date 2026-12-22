package gateway

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// overTLS serves the gateway of l on a TLS listener as stit-gateway does.
func (l *lab) overTLS(maxConns int, h http.Handler) string {
	l.t.Helper()
	borrowed := httptest.NewUnstartedServer(nil)
	borrowed.StartTLS()
	cert := borrowed.TLS.Certificates[0]
	borrowed.Close()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 500 * time.Millisecond, IdleTimeout: 2 * time.Second}
	Configure(srv)
	ln := tls.NewListener(raw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	go srv.Serve(&Listener{Listener: ln, MaxHeaderBytes: 4096, MaxConns: maxConns})
	l.t.Cleanup(func() { srv.Close() })
	return raw.Addr().String()
}

func dialALPN(t *testing.T, addr, proto string) *tls.Conn {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{proto}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if got := c.ConnectionState().NegotiatedProtocol; got != proto {
		t.Fatalf("negotiated %q, want %q", got, proto)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

type field struct{ name, value string }

// frames sends one request as raw frames, which no HTTP library would agree to
// write, and returns the status and code. Status 0 means that the stream or
// the connection was ended without a response.
func frames(t *testing.T, addr string, fields []field, body string) (int, string) {
	t.Helper()
	c := dialALPN(t, addr, "h2")
	io.WriteString(c, http2Preface)
	fr := http2.NewFramer(c, c)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	fr.WriteSettings()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range fields {
		enc.WriteField(hpack.HeaderField{Name: f.name, Value: f.value})
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: body == ""})
	if body != "" {
		fr.WriteData(1, true, []byte(body))
	}
	status, got := 0, ""
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Error("no answer and no end")
			}
			return status, ""
		}
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			status, _ = strconv.Atoi(f.PseudoValue("status"))
		case *http2.DataFrame:
			got += string(f.Data())
		case *http2.RSTStreamFrame:
			return status, ""
		default:
			continue
		}
		if f.Header().Flags.Has(http2.FlagDataEndStream) {
			var e struct {
				Error struct{ Code string } `json:"error"`
			}
			json.Unmarshal([]byte(got), &e)
			return status, e.Error.Code
		}
	}
}

func request(method, path, authority string, extra ...field) []field {
	return append([]field{{":method", method}, {":scheme", "https"}, {":path", path}, {":authority", authority}}, extra...)
}

func TestHTTP2IsJudgedLikeHTTP1(t *testing.T) {
	l := newLab(t, nil)
	addr := l.overTLS(64, l.gw)
	if status, code := frames(t, addr, request("GET", "/products/A-1", host), ""); status != 200 {
		t.Fatalf("a plain request: %d %s", status, code)
	}
	if got := l.app.last(); got.Method != "GET" || got.URI != "/products/A-1" {
		t.Fatalf("the application saw %+v", got)
	}
	n := l.app.count()
	get := func(path string, extra ...field) []field { return request("GET", path, host, extra...) }
	for _, c := range []struct {
		name   string
		fields []field
		body   string
		code   string // empty: the HTTP/2 server may end it before the gateway
	}{
		{"dot segments", get("/products/../admin"), "", CodePath},
		{"encoded separator", get("/products%2fA-1"), "", CodePath},
		{"double encoding", get("/products/%252e"), "", CodePath},
		{"empty segment", get("//products/A-1"), "", CodePath},
		{"absolute target", get("https://" + host + "/products/A-1"), "", ""},
		{"space in the path", get("/products/A-1 HTTP/1.1"), "", ""},
		{"line end in the path", get("/products/A-1\r\nX: y"), "", ""},
		{"line end in a header", get("/products/A-1", field{"x-a", "b\r\nx-c: d"}), "", ""},
		{"two hosts", get("/products/A-1", field{"host", "admin.workshop.example"}), "", CodeHost},
		{"no host", []field{{":method", "GET"}, {":scheme", "https"}, {":path", "/products/A-1"}}, "", CodeHost},
		{"list of hosts", request("GET", "/products/A-1", host+",other"), "", ""},
		{"credentials in the host", request("GET", "/products/A-1", "a@"+host), "", ""},
		{"method override", get("/products/A-1", field{"x-http-method-override", "DELETE"}), "", CodeOverride},
		{"original url", get("/products/A-1", field{"x-original-url", "/admin"}), "", CodeOverride},
		{"unknown method", request("TRACE", "/products/A-1", host), "", CodeMethod},
		{"tunnel", []field{{":method", "CONNECT"}, {":authority", "10.0.4.12:5432"}}, "", ""},
		{"body on a read", get("/products/A-1"), "x", CodeLength},
		{"two lengths", request("POST", "/orders", host, field{"content-length", "2"}, field{"content-length", "3"}), "{}", ""},
		{"length that is not the body's", request("POST", "/orders", host, field{"content-length", "9"}), "{}", ""},
		{"transfer coding", request("POST", "/orders", host, field{"transfer-encoding", "chunked"}), "{}", ""},
		{"trailers", request("POST", "/orders", host, field{"trailer", "x-a"}), "{}", CodeBody},
		{"upgrade", get("/ws/orders", field{"connection", "upgrade"}, field{"upgrade", "websocket"}), "", ""},
		{"large headers", get("/products/A-1", field{"x-a", strings.Repeat("a", 4200)}), "", CodeHeadTooLarge},
	} {
		status, code := frames(t, addr, c.fields, c.body)
		if status != 0 && status < 400 || c.code != "" && code != c.code {
			t.Errorf("%s: %d %q, want %q", c.name, status, code, c.code)
		}
		if got := l.app.count(); got != n {
			t.Fatalf("%s reached the application: %+v", c.name, l.app.last())
		}
	}
}

func TestTheChosenProtocolIsTheOneSpoken(t *testing.T) {
	l := newLab(t, nil)
	addr := l.overTLS(64, l.gw)
	// The HTTP parser would take bare line feeds; only the listener refuses them.
	wire := "GET /products/A-1 HTTP/1.1\nHost: " + host + "\nConnection: close\n\n"
	c := dialALPN(t, addr, "h2")
	io.WriteString(c, wire)
	if b, _ := io.ReadAll(c); strings.Contains(string(b), " 200 ") {
		t.Errorf("HTTP/1.1 on an HTTP/2 connection was answered: %s", b)
	}
	c = dialALPN(t, addr, "http/1.1")
	io.WriteString(c, http2Preface)
	if b, _ := io.ReadAll(c); !strings.Contains(string(b), CodeVersion) {
		t.Errorf("HTTP/2 on an HTTP/1.1 connection: %q", b)
	}
	if l.app.count() != 0 {
		t.Errorf("the application saw %+v", l.app.last())
	}
	for _, proto := range []string{"h2", "http/1.1"} {
		c = dialALPN(t, addr, proto)
		begin := time.Now()
		if _, err := io.ReadAll(c); err != nil || time.Since(begin) > 3*time.Second {
			t.Errorf("%s: a silent connection was kept for %v (%v)", proto, time.Since(begin), err)
		}
	}
}

func TestStreamsCountAgainstTheConnectionLimit(t *testing.T) {
	l := newLab(t, nil)
	entered, leave := make(chan struct{}, 16), make(chan struct{})
	l.app.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-leave
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"sku":"A-1","price":1200}`)
	})
	addr := l.overTLS(3, l.gw)
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	results := make(chan int, 16)
	send := func() {
		req, _ := http.NewRequest("GET", "https://"+addr+"/products/A-1", nil)
		req.Host = host
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Error(err)
			results <- 0
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Errorf("answered over %s", resp.Proto)
		}
		results <- resp.StatusCode
	}
	// One place is the connection's, two more are free.
	for i := 0; i < 3; i++ {
		go send()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatalf("request %d did not get in", i+1)
		}
	}
	send()
	if got := <-results; got != http.StatusServiceUnavailable {
		t.Errorf("the request over the limit: %d", got)
	}
	close(leave)
	for i := 0; i < 3; i++ {
		if got := <-results; got != 200 {
			t.Errorf("a request within the limit: %d", got)
		}
	}
	send()
	if got := <-results; got != 200 {
		t.Errorf("places were not given back: %d", got)
	}
}
