// Package trace emits OpenTelemetry spans over OTLP/HTTP (JSON encoding)
// and carries W3C trace context (`traceparent`) across components.
//
// It is deliberately small: server spans for HTTP handlers, child spans for
// outbound calls, a bounded queue and a batching exporter. Attributes carry
// no user data - method, route pattern, status and STIT reason codes only;
// never paths with identifiers, subjects, tokens or bodies.
//
// A nil *Tracer is valid and does nothing, so components call it
// unconditionally.
package trace

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tracer collects spans of one service and exports them in batches.
type Tracer struct {
	Service  string
	Endpoint string // base URL of the collector, e.g. http://collector:4318
	// Sample is the share of root spans that are recorded (0..1); spans with
	// a sampled parent are always recorded.
	Sample float64
	// IgnoreIncoming starts a new trace for every request instead of
	// continuing the caller's: for listeners that face the internet, where
	// a caller could otherwise force every request to be recorded.
	IgnoreIncoming bool
	Client         *http.Client

	mu      sync.Mutex
	queue   []*Span
	dropped int64
	sent    int64
	failed  int64
	wake    chan struct{}
	once    sync.Once
	stop    chan struct{}
	stopped chan struct{}
}

const maxQueue = 4096

// Span is one timed operation.
type Span struct {
	t        *Tracer
	TraceID  [16]byte
	SpanID   [8]byte
	Parent   [8]byte
	Name     string
	Kind     int // 2 server, 3 client, 1 internal
	Start    time.Time
	End      time.Time
	Attrs    map[string]string
	Error    bool
	sampled  bool
	finished bool
}

type ctxKey struct{}

// FromContext returns the span in ctx, or nil.
func FromContext(ctx context.Context) *Span {
	s, _ := ctx.Value(ctxKey{}).(*Span)
	return s
}

func random(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
}

// ParseTraceparent reads a W3C traceparent header.
func ParseTraceparent(h string) (trace [16]byte, parent [8]byte, sampled, ok bool) {
	parts := strings.Split(strings.TrimSpace(h), "-")
	if len(parts) != 4 || parts[0] != "00" || len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return trace, parent, false, false
	}
	if _, err := hex.Decode(trace[:], []byte(parts[1])); err != nil || trace == ([16]byte{}) {
		return trace, parent, false, false
	}
	if _, err := hex.Decode(parent[:], []byte(parts[2])); err != nil || parent == ([8]byte{}) {
		return trace, parent, false, false
	}
	flags, err := strconv.ParseUint(parts[3], 16, 8)
	if err != nil {
		return trace, parent, false, false
	}
	return trace, parent, flags&1 == 1, true
}

// Traceparent renders the header for the span.
func (s *Span) Traceparent() string {
	if s == nil {
		return ""
	}
	flags := "00"
	if s.sampled {
		flags = "01"
	}
	return "00-" + hex.EncodeToString(s.TraceID[:]) + "-" + hex.EncodeToString(s.SpanID[:]) + "-" + flags
}

func (t *Tracer) sampleRoot() bool {
	if t.Sample >= 1 {
		return true
	}
	if t.Sample <= 0 {
		return false
	}
	var b [8]byte
	random(b[:])
	v := float64(uint64(b[0])<<48|uint64(b[1])<<40|uint64(b[2])<<32|uint64(b[3])<<24|uint64(b[4])<<16|uint64(b[5])<<8|uint64(b[6])) / float64(1<<56)
	return v < t.Sample
}

// Start begins a span. The parent is the span in ctx, else the traceparent
// given (from an incoming request), else a new trace.
func (t *Tracer) Start(ctx context.Context, name string, kind int, traceparent string) (context.Context, *Span) {
	if t == nil {
		return ctx, nil
	}
	s := &Span{t: t, Name: name, Kind: kind, Start: time.Now(), Attrs: map[string]string{}}
	random(s.SpanID[:])
	if p := FromContext(ctx); p != nil {
		s.TraceID, s.Parent, s.sampled = p.TraceID, p.SpanID, p.sampled
	} else if tr, parent, sampled, ok := ParseTraceparent(traceparent); ok {
		s.TraceID, s.Parent, s.sampled = tr, parent, sampled || t.sampleRoot()
	} else {
		random(s.TraceID[:])
		s.sampled = t.sampleRoot()
	}
	return context.WithValue(ctx, ctxKey{}, s), s
}

// Set records an attribute.
func (s *Span) Set(key, value string) {
	if s == nil {
		return
	}
	s.Attrs[key] = value
}

// Finish ends the span and queues it for export.
func (s *Span) Finish(failed bool) {
	if s == nil || s.finished {
		return
	}
	s.finished, s.End, s.Error = true, time.Now(), failed
	if !s.sampled || s.t.Endpoint == "" {
		return
	}
	t := s.t
	t.once.Do(t.run)
	t.mu.Lock()
	if len(t.queue) >= maxQueue {
		t.dropped++
		t.mu.Unlock()
		return
	}
	t.queue = append(t.queue, s)
	full := len(t.queue) >= 512
	t.mu.Unlock()
	if full {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

// Stats returns export counters for the metrics endpoint.
func (t *Tracer) Stats() map[string]int64 {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return map[string]int64{"trace_spans_sent": t.sent, "trace_spans_dropped": t.dropped, "trace_export_failed": t.failed}
}

func (t *Tracer) run() {
	t.wake = make(chan struct{}, 1)
	t.stop = make(chan struct{})
	t.stopped = make(chan struct{})
	go func() {
		defer close(t.stopped)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
			case <-t.wake:
			case <-t.stop:
				t.Flush()
				return
			}
			t.Flush()
		}
	}()
}

// Close exports what is queued and stops the exporter.
func (t *Tracer) Close() {
	if t == nil || t.stop == nil {
		return
	}
	close(t.stop)
	<-t.stopped
}

// Flush exports the queued spans now.
func (t *Tracer) Flush() {
	t.mu.Lock()
	batch := t.queue
	t.queue = nil
	t.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	body, _ := json.Marshal(t.encode(batch))
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimSuffix(t.Endpoint, "/")+"/v1/traces", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil || resp.StatusCode/100 != 2 {
		t.failed++
		t.dropped += int64(len(batch))
		if resp != nil {
			resp.Body.Close()
		}
		return
	}
	resp.Body.Close()
	t.sent += int64(len(batch))
}

type kv struct {
	Key   string         `json:"key"`
	Value map[string]any `json:"value"`
}

func (t *Tracer) encode(batch []*Span) map[string]any {
	spans := make([]map[string]any, 0, len(batch))
	for _, s := range batch {
		attrs := make([]kv, 0, len(s.Attrs))
		for k, v := range s.Attrs {
			attrs = append(attrs, kv{Key: k, Value: map[string]any{"stringValue": v}})
		}
		sp := map[string]any{
			"traceId":           hex.EncodeToString(s.TraceID[:]),
			"spanId":            hex.EncodeToString(s.SpanID[:]),
			"name":              s.Name,
			"kind":              s.Kind,
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.End.UnixNano(), 10),
			"attributes":        attrs,
			"status":            map[string]any{"code": 1},
		}
		if s.Parent != ([8]byte{}) {
			sp["parentSpanId"] = hex.EncodeToString(s.Parent[:])
		}
		if s.Error {
			sp["status"] = map[string]any{"code": 2}
		}
		spans = append(spans, sp)
	}
	return map[string]any{"resourceSpans": []any{map[string]any{
		"resource":   map[string]any{"attributes": []kv{{Key: "service.name", Value: map[string]any{"stringValue": t.Service}}}},
		"scopeSpans": []any{map[string]any{"scope": map[string]any{"name": "stit"}, "spans": spans}},
	}}}
}

// statusRecorder captures the status of a response.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Middleware records a server span per request. The span name is the route
// pattern the mux matched (or the method alone), never the raw path.
func (t *Tracer) Middleware(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		incoming := r.Header.Get("traceparent")
		if t.IgnoreIncoming {
			incoming = ""
		}
		ctx, span := t.Start(r.Context(), r.Method, 2, incoming)
		rec := &statusRecorder{ResponseWriter: w}
		r = r.WithContext(ctx)
		if hj, ok := w.(http.Hijacker); ok {
			next.ServeHTTP(hijackable{rec, hj}, r)
		} else {
			next.ServeHTTP(rec, r)
		}
		if r.Pattern != "" {
			span.Name = r.Pattern
		}
		span.Set("http.request.method", r.Method)
		if r.Pattern != "" {
			span.Set("http.route", r.Pattern)
		}
		status := rec.status
		if status == 0 {
			status = http.StatusOK // hijacked
		}
		span.Set("http.response.status_code", strconv.Itoa(status))
		if reason := w.Header().Get("Stit-Reason"); reason != "" {
			span.Set("stit.reason", reason)
		}
		span.Finish(status >= 500)
	})
}

type hijackable struct {
	*statusRecorder
	hj http.Hijacker
}

// Hijack keeps CONNECT and WebSocket working through the middleware.
func (h hijackable) Hijack() (net.Conn, *bufio.ReadWriter, error) { return h.hj.Hijack() }
