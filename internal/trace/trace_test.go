package trace

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type collector struct {
	mu    sync.Mutex
	spans []map[string]any
	srv   *httptest.Server
}

func newCollector(t *testing.T) *collector {
	c := &collector{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		var body struct {
			ResourceSpans []struct {
				Resource struct {
					Attributes []map[string]any `json:"attributes"`
				} `json:"resource"`
				ScopeSpans []struct {
					Spans []map[string]any `json:"spans"`
				} `json:"scopeSpans"`
			} `json:"resourceSpans"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			w.WriteHeader(400)
			return
		}
		c.mu.Lock()
		for _, rs := range body.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				c.spans = append(c.spans, ss.Spans...)
			}
		}
		c.mu.Unlock()
	}))
	t.Cleanup(c.srv.Close)
	return c
}

func attr(span map[string]any, key string) string {
	for _, a := range span["attributes"].([]any) {
		m := a.(map[string]any)
		if m["key"] == key {
			return m["value"].(map[string]any)["stringValue"].(string)
		}
	}
	return ""
}

func TestServerSpansContinueTheCallersTrace(t *testing.T) {
	c := newCollector(t)
	tr := &Tracer{Service: "stit-test", Endpoint: c.srv.URL, Sample: 1}
	mux := http.NewServeMux()
	var downstream string
	mux.HandleFunc("GET /orders/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, child := tr.Start(r.Context(), "broker.call", 3, "")
		downstream = child.Traceparent()
		child.Finish(false)
		w.Header().Set("Stit-Reason", "ok")
		w.WriteHeader(200)
	})
	mux.HandleFunc("POST /fail", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) })
	h := tr.Middleware(mux)

	req := httptest.NewRequest("GET", "/orders/o-1001?token=secret", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	h.ServeHTTP(httptest.NewRecorder(), req)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/fail", nil))
	tr.Flush()

	if len(c.spans) != 3 {
		t.Fatalf("%d spans", len(c.spans))
	}
	var server, child, failed map[string]any
	for _, s := range c.spans {
		switch s["name"] {
		case "GET /orders/{id}":
			server = s
		case "broker.call":
			child = s
		case "POST /fail":
			failed = s
		}
	}
	if server == nil || child == nil || failed == nil {
		t.Fatalf("spans: %v", c.spans)
	}
	if server["traceId"] != "4bf92f3577b34da6a3ce929d0e0e4736" || server["parentSpanId"] != "00f067aa0ba902b7" {
		t.Fatalf("the caller's trace was not continued: %v", server)
	}
	if child["traceId"] != server["traceId"] || child["parentSpanId"] != server["spanId"] {
		t.Fatalf("child span not linked: %v", child)
	}
	if !strings.HasPrefix(downstream, "00-4bf92f3577b34da6a3ce929d0e0e4736-") || !strings.HasSuffix(downstream, "-01") {
		t.Fatalf("outbound traceparent: %q", downstream)
	}
	if attr(server, "http.route") != "/orders/{id}" && attr(server, "http.route") != "GET /orders/{id}" {
		t.Fatalf("route: %v", server["attributes"])
	}
	if attr(server, "http.response.status_code") != "200" || attr(server, "stit.reason") != "ok" {
		t.Fatalf("attributes: %v", server["attributes"])
	}
	// No raw path, identifier or query string anywhere.
	raw, _ := json.Marshal(c.spans)
	for _, leak := range []string{"o-1001", "secret", "token"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("span data carries %q: %s", leak, raw)
		}
	}
	if failed["status"].(map[string]any)["code"] != float64(2) {
		t.Fatalf("a 503 is not an error span: %v", failed)
	}
}

func TestUnsampledAndNilTracersExportNothing(t *testing.T) {
	c := newCollector(t)
	off := &Tracer{Service: "s", Endpoint: c.srv.URL, Sample: 0}
	h := off.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	off.Flush()
	if len(c.spans) != 0 {
		t.Fatalf("an unsampled trace was exported: %v", c.spans)
	}
	var none *Tracer
	ctx, s := none.Start(t.Context(), "x", 1, "")
	s.Set("k", "v")
	s.Finish(true)
	if FromContext(ctx) != nil || none.Middleware(http.NotFoundHandler()) == nil {
		t.Fatal("a nil tracer did something")
	}
	if _, _, _, ok := ParseTraceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"); ok {
		t.Fatal("an all-zero trace id was accepted")
	}
}

func TestHijackPassesThrough(t *testing.T) {
	tr := &Tracer{Service: "s", Sample: 1}
	srv := httptest.NewServer(tr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(500)
			return
		}
		c, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		rw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		rw.Flush()
		c.Close()
	})))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}

func TestPublicListenersStartTheirOwnTraces(t *testing.T) {
	c := newCollector(t)
	tr := &Tracer{Service: "gw", Endpoint: c.srv.URL, Sample: 0, IgnoreIncoming: true}
	h := tr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest("GET", "/", nil)
	// A caller on the internet asks for its request to be recorded.
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	h.ServeHTTP(httptest.NewRecorder(), req)
	tr.Flush()
	if len(c.spans) != 0 {
		t.Fatalf("an outside caller forced sampling: %v", c.spans)
	}
}
