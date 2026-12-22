package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/strictjson"
	"github.com/brstic/stit/internal/trace"
)

// Backend is where a workload runs. The address comes from deployment
// configuration, never from a request.
type Backend struct {
	// URL is the base, for example https://10.0.3.10:8443.
	URL string
	// Transport reaches the backend over the verified internal channel
	// (mutual TLS in production).
	Transport http.RoundTripper
	// Dial opens a raw connection for WebSocket routes. Nil uses plain TCP
	// to the host of URL.
	Dial func(ctx context.Context) (net.Conn, error)
}

// Gateway is the public HTTP handler.
type Gateway struct {
	Source enforce.Source
	// Auth verifies end-user tokens. Nil means no request is authenticated.
	Auth authn.Authenticator
	// Backends and Static are keyed by workload name.
	Backends map[string]Backend
	Static   map[string]fs.FS
	// Quarantine receives uploads. Nil refuses upload routes.
	Quarantine *Quarantine
	// Secrets resolves secret references of webhook routes.
	Secrets func(ref string) ([]byte, bool)
	// TrustedProxies are the only peers whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix
	// Scheme is what clients used to reach the gateway ("https").
	Scheme string
	// Events receives one record per refusal, per reported deviation and per
	// sensitive request.
	Events func(audit.Event)
	Clock  func() time.Time
	// BodyTimeout bounds reading a request body; BackendTimeout bounds the
	// whole exchange with the application.
	BodyTimeout    time.Duration
	BackendTimeout time.Duration
	// DecideOnly turns the gateway into an Envoy ext_authz HTTP service:
	// every request is checked exactly as when proxying, and an allowed one
	// is answered with 200 and the headers the application is to receive
	// instead of being forwarded. Envoy forwards it. See DecideOnly in
	// docs/contracts.md for what this mode cannot check.
	DecideOnly bool
	// SecurityTxt tells finders of a weakness whom to write to. Nil leaves
	// the address to the application.
	SecurityTxt *SecurityTxt

	mu     sync.Mutex
	counts map[string]int64
}

func (g *Gateway) now() time.Time {
	if g.Clock != nil {
		return g.Clock()
	}
	return time.Now()
}

func (g *Gateway) count(key string) {
	g.mu.Lock()
	if g.counts == nil {
		g.counts = map[string]int64{}
	}
	g.counts[key]++
	g.mu.Unlock()
}

// Stats returns counters: "allowed", "forwarded", and "refused:<code>".
func (g *Gateway) Stats() map[string]int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int64, len(g.counts))
	for k, v := range g.counts {
		out[k] = v
	}
	return out
}

// exchange carries what is known about one request.
type exchange struct {
	g        *Gateway
	w        http.ResponseWriter
	r        *http.Request
	id       string
	tenant   string
	host     string
	path     string
	clientIP string
	identity decision.Identity
	token    string
	route    *policy.Route
	rp       *policy.RoutePolicy
	bodyRead bool
	act      *enforce.Active
}

func (x *exchange) event(typ, reason string, detail map[string]any) {
	if x.g.Events == nil {
		return
	}
	e := audit.Event{ID: x.id, Time: x.g.now().Unix(), Type: typ, Tenant: x.tenant, Subject: x.identity.Subject, Reason: reason, Detail: detail}
	if x.rp != nil {
		e.Service = x.rp.Spec.Workload
	}
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	e.Detail["method"], e.Detail["path"], e.Detail["client"] = x.r.Method, x.path, x.clientIP
	if x.route != nil {
		e.Detail["route"] = x.route.ID
	}
	x.g.Events(e)
}

// deviates records a body outside the route's contract and reports whether
// the route only wants to know about it.
func (x *exchange) deviates(code string, err error) bool {
	if x.route.Contract != "report" {
		return false
	}
	x.g.count("reported:" + code)
	// The text can quote member names, which the sender chooses.
	what := err.Error()
	if len(what) > 200 {
		what = strings.ToValidUTF8(what[:200], "") + "..."
	}
	x.event("gateway.reported", code, map[string]any{"deviation": what})
	return true
}

// refuse answers with an error and records why.
func (x *exchange) refuse(status int, code, message string) {
	x.g.count("refused:" + code)
	x.event("gateway.refused", code, nil)
	h := x.w.Header()
	if x.r.ContentLength != 0 && !x.bodyRead {
		// The body of a refused request is not waited for.
		h.Set("Connection", "close")
	}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	x.w.WriteHeader(status)
	if x.r.Method != http.MethodHead {
		json.NewEncoder(x.w).Encode(map[string]any{"error": map[string]any{"code": code, "message": message, "status": status, "requestId": x.id}})
	}
}

var headStatus = map[string]int{CodeHeadTooLarge: http.StatusRequestHeaderFieldsTooLarge, CodeMethod: http.StatusMethodNotAllowed, CodeVersion: http.StatusHTTPVersionNotSupported}

// checkRequest repeats, on the parsed request, the checks that do not depend
// on raw bytes. They hold whatever transport delivered the request.
func checkRequest(r *http.Request) (string, error) {
	if !knownMethods[r.Method] {
		return "", bad(CodeMethod)
	}
	path, _, _ := strings.Cut(r.RequestURI, "?")
	if err := CheckPath(path); err != nil {
		return "", err
	}
	for name := range r.Header {
		if overrideHeaders[strings.ToLower(name)] {
			return "", bad(CodeOverride)
		}
	}
	if len(r.Header["Content-Length"]) > 1 || len(r.TransferEncoding) > 1 {
		return "", bad(CodeLength)
	}
	return path, nil
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func (g *Gateway) trusted(a netip.Addr) bool {
	for _, p := range g.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientAddress believes X-Forwarded-For only when the connection comes from
// an approved proxy, and then takes the last address no approved proxy added.
func (g *Gateway) clientAddress(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	remote := ap.Addr().Unmap()
	if !g.trusted(remote) {
		return remote.String()
	}
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			break
		}
		if a = a.Unmap(); !g.trusted(a) {
			return a.String()
		}
	}
	return remote.String()
}

var denyStatus = map[string]int{
	decision.ReasonRouteUnknown:  http.StatusNotFound,
	decision.ReasonMethod:        http.StatusMethodNotAllowed,
	decision.ReasonAuthRequired:  http.StatusUnauthorized,
	decision.ReasonBudget:        http.StatusTooManyRequests,
	decision.ReasonPolicyExpired: http.StatusServiceUnavailable,
	decision.ReasonDependency:    http.StatusServiceUnavailable,
}

// ServeHTTP implements http.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x := &exchange{g: g, w: w, r: r, id: grant.NewID(), path: r.URL.Path}
	w.Header().Set("Stit-Request-Id", x.id)
	x.clientIP = g.clientAddress(r)
	if code, ok := rejection(r); ok {
		status := headStatus[code]
		if status == 0 {
			status = http.StatusBadRequest
		}
		w.Header().Set("Connection", "close")
		x.path = ""
		x.refuse(status, code, "the request is not unambiguous HTTP/1.1")
		return
	}
	if sc := streamedConn(r); sc != nil {
		release, ok := sc.takeStream()
		if !ok {
			w.Header().Set("Retry-After", "1")
			x.path = ""
			x.refuse(http.StatusServiceUnavailable, "too_many_requests_open", "the gateway has no place for another request")
			return
		}
		defer release()
		if err := checkStream(r, sc.l.MaxHeaderBytes); err != nil {
			var he *HeadError
			errors.As(err, &he)
			status := headStatus[he.Code]
			if status == 0 {
				status = http.StatusBadRequest
			}
			w.Header().Set("Connection", "close")
			x.path = ""
			x.refuse(status, he.Code, "the request is not unambiguous")
			return
		}
	}
	// A request that asks for another protocol leaves the connection in a
	// state only that protocol defines; unless the upgrade happens, the
	// connection ends with this response.
	if len(r.Header["Upgrade"]) > 0 {
		w.Header().Set("Connection", "close")
	}
	path, err := checkRequest(r)
	if err != nil {
		var he *HeadError
		errors.As(err, &he)
		status := headStatus[he.Code]
		if status == 0 {
			status = http.StatusBadRequest
		}
		x.refuse(status, he.Code, "the request is not unambiguous")
		return
	}
	x.path, x.host = path, hostOnly(r.Host)

	begin := time.Now()
	act := g.Source.Current()
	if act == nil {
		x.refuse(http.StatusServiceUnavailable, "policy_unavailable", "no verified policy is active")
		return
	}
	x.tenant, x.act = act.Set.Tenant, act
	if g.serveSecurityTxt(x) {
		return
	}

	// Identity. A token that is present must verify; a bad token is never
	// downgraded to an anonymous request.
	if tok := authn.Bearer(r); tok != "" {
		if g.Auth == nil {
			x.refuse(http.StatusUnauthorized, "invalid_token", "the token was not accepted")
			return
		}
		p, err := g.Auth.Verify(r.Context(), tok)
		if errors.Is(err, authn.ErrUnavailable) {
			x.w.Header().Set("Retry-After", "10")
			x.refuse(http.StatusServiceUnavailable, "identity_provider_unavailable", "the sign-in cannot be checked right now")
			return
		}
		if err != nil {
			x.refuse(http.StatusUnauthorized, "invalid_token", "the token was not accepted")
			return
		}
		x.identity, x.token = p.Identity(act.Set.Environment), tok
	}

	d := act.Engine.AuthorizeRoute(r.Context(), decision.RouteRequest{Identity: x.identity, Host: x.host, Method: r.Method, Path: path, Client: "ip:" + x.clientIP})
	act.Timing.Observe(time.Since(begin))
	x.route, x.rp = d.Route, d.Policy
	if !d.Allow {
		if d.Reason == decision.ReasonPolicyExpired {
			// Local authorization does not work. Only the pre-signed
			// static profile may still be served; nothing is forwarded.
			if rp, rt := act.Engine.PublicStatic(x.host, r.Method, path); rt != nil {
				x.route, x.rp = rt, rp
				g.count("static_fallback")
				g.serveStatic(x)
				return
			}
		}
		status := denyStatus[d.Reason]
		if status == 0 {
			status = http.StatusForbidden
		}
		if d.Reason == decision.ReasonAuthRequired {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		if d.Reason == decision.ReasonBudget {
			after := int(d.RetryAfter / time.Second)
			if after < 1 {
				after = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(after))
		}
		x.refuse(status, d.Reason, "the request was not allowed")
		return
	}
	g.count("allowed")
	if g.DecideOnly {
		g.decide(x)
		return
	}
	switch {
	case x.route.Static:
		g.serveStatic(x)
	case x.route.Upload != nil:
		g.serveUpload(x)
	case x.route.WebSocket != nil:
		g.serveWebSocket(x)
	default:
		g.serveProxy(x)
	}
}

// limitOf returns the body limit of the route.
func limitOf(rp *policy.RoutePolicy, rt *policy.Route) int64 {
	switch {
	case rt.MaxBodyBytes > 0:
		return rt.MaxBodyBytes
	case rp.Spec.Limits.MaxBodyBytes > 0:
		return rp.Spec.Limits.MaxBodyBytes
	}
	return 1 << 20
}

// readBody reads at most limit bytes and refuses anything longer.
func (x *exchange) readBody(limit int64) ([]byte, bool) {
	r := x.r
	if r.ContentLength > limit {
		x.refuse(http.StatusRequestEntityTooLarge, "body_too_large", fmt.Sprintf("body exceeds %d bytes", limit))
		return nil, false
	}
	timeout := x.g.BodyTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	http.NewResponseController(x.w).SetReadDeadline(time.Now().Add(timeout))
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		x.w.Header().Set("Connection", "close")
		x.refuse(http.StatusBadRequest, CodeBody, "the request body could not be read as framed")
		return nil, false
	}
	if int64(len(raw)) > limit {
		x.w.Header().Set("Connection", "close")
		x.refuse(http.StatusRequestEntityTooLarge, "body_too_large", fmt.Sprintf("body exceeds %d bytes", limit))
		return nil, false
	}
	http.NewResponseController(x.w).SetReadDeadline(time.Time{})
	x.bodyRead = true
	return raw, true
}

// mediaType returns the media type when the header is one this gateway
// reads the same way as any backend: a plain type with at most a UTF-8
// charset parameter.
func mediaType(h string) (string, bool) {
	if h == "" {
		return "", false
	}
	mt, params, err := mime.ParseMediaType(h)
	if err != nil {
		return "", false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return "", false
		}
	}
	return mt, true
}

func oneOf(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// WebhookSignature computes the header value a sender must present:
// "t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>".
func WebhookSignature(secret, body []byte, at time.Time) string {
	t := strconv.FormatInt(at.Unix(), 10)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(t + "."))
	m.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func (x *exchange) verifyWebhook(wh *policy.Webhook, raw []byte) bool {
	secret, ok := []byte(nil), false
	if x.g.Secrets != nil {
		secret, ok = x.g.Secrets(wh.SecretRef)
	}
	if !ok || len(secret) == 0 {
		x.refuse(http.StatusServiceUnavailable, "webhook_secret_unavailable", "the webhook cannot be verified right now")
		return false
	}
	fail := func() bool {
		x.refuse(http.StatusUnauthorized, "webhook_signature", "the webhook signature was not accepted")
		return false
	}
	values := x.r.Header.Values(wh.SignatureHeader)
	if len(values) != 1 {
		return fail()
	}
	var ts, sig string
	for _, part := range strings.Split(values[0], ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	at, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || sig == "" {
		return fail()
	}
	tol := int64(wh.ToleranceSecs)
	if tol <= 0 {
		tol = 300
	}
	if d := x.g.now().Unix() - at; d > tol || d < -tol {
		return fail()
	}
	want := WebhookSignature(secret, raw, time.Unix(at, 0))
	if !hmac.Equal([]byte(want), []byte("t="+ts+",v1="+strings.ToLower(sig))) {
		return fail()
	}
	return true
}

// prepareBody applies, in order: size limit, content type, webhook signature
// over the bytes as received, bounded decompression, unambiguous JSON and
// the positive schema. It returns exactly the bytes the backend will get.
func (x *exchange) prepareBody() ([]byte, bool) {
	r, rt := x.r, x.route
	hasBody := r.ContentLength != 0
	if hasBody && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
		x.w.Header().Set("Connection", "close")
		x.refuse(http.StatusBadRequest, "unexpected_body", "this method carries no body here")
		return nil, false
	}
	raw, ok := x.readBody(limitOf(x.rp, rt))
	if !ok {
		return nil, false
	}
	mt := ""
	if len(raw) > 0 || rt.Request != nil {
		var good bool
		mt, good = mediaType(r.Header.Get("Content-Type"))
		if len(r.Header.Values("Content-Type")) > 1 || !good || (len(rt.ContentTypes) > 0 && !oneOf(rt.ContentTypes, mt)) {
			x.refuse(http.StatusUnsupportedMediaType, "content_type", "the content type is not accepted on this route")
			return nil, false
		}
	}
	if rt.Webhook != nil && !x.verifyWebhook(rt.Webhook, raw) {
		return nil, false
	}
	body := raw
	switch enc := strings.ToLower(strings.TrimSpace(strings.Join(r.Header.Values("Content-Encoding"), ","))); enc {
	case "", "identity":
	case "gzip":
		max := x.rp.Spec.Limits.MaxDecompressedBytes
		if max <= 0 {
			max = limitOf(x.rp, rt)
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err == nil {
			zr.Multistream(false)
			body, err = io.ReadAll(io.LimitReader(zr, max+1))
		}
		if err != nil {
			x.refuse(http.StatusBadRequest, "malformed_encoding", "the compressed body is not valid")
			return nil, false
		}
		if int64(len(body)) > max {
			x.refuse(http.StatusRequestEntityTooLarge, "decompressed_too_large", fmt.Sprintf("decompressed body exceeds %d bytes", max))
			return nil, false
		}
	default:
		x.refuse(http.StatusUnsupportedMediaType, "content_encoding", "only gzip or no encoding is accepted")
		return nil, false
	}
	if mt == "application/json" || rt.Request != nil {
		if err := strictjson.Validate(body); err != nil {
			code := "malformed_json"
			if errors.Is(err, strictjson.ErrDuplicateKey) {
				code = "duplicate_json_key"
			}
			x.refuse(http.StatusBadRequest, code, "the body is not unambiguous JSON")
			return nil, false
		}
	}
	if rt.Request != nil {
		v, err := strictjson.Generic(body)
		if err == nil {
			err = rt.Request.Validate(v)
		}
		if err != nil && !x.deviates("schema_violation", err) {
			x.refuse(http.StatusUnprocessableEntity, "schema_violation", err.Error())
			return nil, false
		}
	}
	return body, true
}

// Headers that describe the connection, not the request.
var hopByHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true, "proxy-connection": true,
	"te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
}

// internalHeader reports headers only this gateway may create on the
// internal channel: identity, forwarding and platform headers. Whatever the
// client sent under these names is dropped.
func internalHeader(lower string) bool {
	switch lower {
	case "forwarded", "via", "x-real-ip", "x-client-ip", "true-client-ip", "x-cluster-client-ip", "cf-connecting-ip", "x-remote-user", "remote-user", "x-user", "x-authenticated-user",
		"traceparent", "tracestate", "baggage":
		return true
	}
	for _, p := range []string{"stit-", "x-stit-", "x-forwarded-", "x-original-", "x-envoy-", "x-accel-", "x-sendfile"} {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// forwardHeaders builds the header set of the request written to the backend.
func (x *exchange) forwardHeaders() http.Header {
	out := http.Header{}
	drop := map[string]bool{}
	for _, v := range x.r.Header.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	for name, values := range x.r.Header {
		lower := strings.ToLower(name)
		if hopByHop[lower] || drop[lower] || internalHeader(lower) {
			continue
		}
		switch lower {
		case "content-length", "content-encoding", "expect", "host", "authorization":
			continue
		}
		out[name] = append([]string(nil), values...)
	}
	scheme := x.g.Scheme
	if scheme == "" {
		scheme = "https"
	}
	out.Set("X-Forwarded-For", x.clientIP)
	out.Set("X-Forwarded-Proto", scheme)
	out.Set("X-Forwarded-Host", x.host)
	out.Set("Stit-Request-Id", x.id)
	out.Set("Stit-Route", x.route.ID)
	out.Set("Stit-Tenant", x.tenant)
	if x.identity.Verified {
		// The token is passed on only after this gateway verified it; the
		// application presents it when it asks for an operation grant.
		out.Set("Stit-Subject", x.identity.Subject)
		out.Set("Authorization", "Bearer "+x.token)
	}
	return out
}

// decide answers an Envoy ext_authz check for an allowed request: 200 with
// the headers the gateway would have created for the application, and the
// list of client-supplied headers Envoy must remove (only this gateway may
// create them). Uploads need the gateway's quarantine and are refused here.
func (g *Gateway) decide(x *exchange) {
	switch {
	case x.route.Upload != nil:
		x.refuse(http.StatusNotImplemented, "upload_needs_gateway", "upload routes are served by the gateway itself, not through ext_authz")
		return
	case x.route.Static, x.route.WebSocket != nil:
		// Nothing to validate before the request is passed on.
	default:
		// The body Envoy included (with_request_body) is checked like a
		// proxied one: size, content type, schema, webhook signature.
		if _, ok := x.prepareBody(); !ok {
			return
		}
	}
	h := x.w.Header()
	set := map[string]bool{}
	for name, values := range x.forwardHeaders() {
		lower := strings.ToLower(name)
		if internalHeader(lower) || lower == "authorization" {
			h[name] = values
			set[lower] = true
		}
	}
	if span := trace.FromContext(x.r.Context()); span != nil {
		span.Set("stit.route", x.route.ID)
		h.Set("traceparent", span.Traceparent())
		set["traceparent"] = true
	}
	// Client-supplied headers only the gateway may create are removed;
	// those the gateway sets itself are replaced by Envoy instead (it
	// removes after setting, so listing them would drop the gateway's own).
	var remove []string
	for name := range x.r.Header {
		lower := strings.ToLower(name)
		if internalHeader(lower) && !set[lower] {
			remove = append(remove, lower)
		}
	}
	sort.Strings(remove)
	if len(remove) > 0 {
		h.Set("X-Envoy-Auth-Headers-To-Remove", strings.Join(remove, ","))
	}
	g.count("decided")
	if x.route.Sensitive {
		x.event("gateway.decided", "ok", nil)
	}
	x.w.WriteHeader(http.StatusOK)
}

func (g *Gateway) serveProxy(x *exchange) {
	body, ok := x.prepareBody()
	if !ok {
		return
	}
	be, ok := g.Backends[x.rp.Spec.Workload]
	if !ok || be.URL == "" {
		x.refuse(http.StatusServiceUnavailable, "backend_unavailable", "the application is not reachable")
		return
	}
	timeout := g.BackendTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(x.r.Context(), timeout)
	defer cancel()
	// A new request is written from the parts that were checked: the same
	// method, the same path bytes, the same query and the validated body
	// with an exact length. Nothing of the original framing survives.
	target := strings.TrimSuffix(be.URL, "/") + x.path
	if x.r.URL.RawQuery != "" {
		target += "?" + x.r.URL.RawQuery
	}
	out, err := http.NewRequestWithContext(ctx, x.r.Method, target, bytes.NewReader(body))
	if err != nil || out.URL.EscapedPath() != x.path {
		x.refuse(http.StatusBadRequest, CodePath, "the path cannot be forwarded unchanged")
		return
	}
	out.Header = x.forwardHeaders()
	// The application continues this gateway's trace, never the caller's:
	// a traceparent from the internet was not forwarded above.
	if span := trace.FromContext(x.r.Context()); span != nil {
		span.Set("stit.route", x.route.ID)
		out.Header.Set("traceparent", span.Traceparent())
	}
	out.Host = x.host
	out.ContentLength = int64(len(body))
	if len(body) == 0 {
		out.Body = http.NoBody
	}
	rt := be.Transport
	if rt == nil {
		rt = defaultBackend
	}
	asked := time.Now()
	resp, err := rt.RoundTrip(out)  // RoundTrip never follows redirects
	if x.r.Context().Err() == nil { // not when the client left
		x.act.Answered(time.Since(asked), err != nil || resp.StatusCode >= 500)
	}
	if err != nil {
		x.refuse(http.StatusBadGateway, "backend_error", "the application did not answer")
		return
	}
	defer resp.Body.Close()
	g.count("forwarded")
	if x.route.Sensitive {
		x.event("gateway.request", "ok", map[string]any{"status": resp.StatusCode})
	}
	max := x.rp.Spec.Limits.MaxResponseBytes
	if max <= 0 {
		max = 8 << 20
	}
	if resp.ContentLength > max {
		x.refuse(http.StatusBadGateway, "response_too_large", "the application's answer exceeds the limit")
		return
	}
	h := x.w.Header()
	for name, values := range resp.Header {
		lower := strings.ToLower(name)
		// Where else this site can be reached is not the application's to say.
		if hopByHop[lower] || internalHeader(lower) || lower == "alt-svc" {
			continue
		}
		h[name] = values
	}
	h.Set("X-Content-Type-Options", "nosniff")
	if x.route.Response != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// The contracted structure is checked before a byte leaves.
		data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err == nil && int64(len(data)) > max {
			err = errors.New("too large")
		}
		if err == nil {
			var v any
			if v, err = strictjson.Generic(data); err == nil {
				err = x.route.Response.Validate(v)
			}
			if err != nil && x.deviates("response_contract_violation", err) {
				err = nil
			}
		}
		if err != nil {
			for name := range h {
				if name != "Stit-Request-Id" {
					h.Del(name)
				}
			}
			x.refuse(http.StatusBadGateway, "response_contract_violation", "the application's answer does not match the contract")
			return
		}
		h.Set("Content-Length", strconv.Itoa(len(data)))
		x.w.WriteHeader(resp.StatusCode)
		x.w.Write(data)
		return
	}
	// With a small limit the answer is held until it is known to fit, so an
	// oversized one is replaced by a clean refusal. Larger answers are
	// streamed and cut at the limit.
	var head []byte
	if max <= streamAbove {
		head, err = io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err != nil || int64(len(head)) > max {
			for name := range h {
				if name != "Stit-Request-Id" {
					h.Del(name)
				}
			}
			code := "response_too_large"
			if err != nil {
				code = "backend_error"
			}
			x.refuse(http.StatusBadGateway, code, "the application's answer could not be passed on")
			return
		}
		h.Set("Content-Length", strconv.Itoa(len(head)))
		x.w.WriteHeader(resp.StatusCode)
		x.w.Write(head)
		return
	}
	x.w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(x.w, io.LimitReader(resp.Body, max+1))
	if n > max {
		// The limit was passed in a streamed answer: cut the connection so
		// the client cannot mistake the part for the whole.
		g.count("refused:response_too_large")
		x.event("gateway.refused", "response_too_large", nil)
		panic(http.ErrAbortHandler)
	}
}

// streamAbove is the response limit up to which answers are buffered.
const streamAbove = 64 << 10

func (g *Gateway) serveStatic(x *exchange) {
	if x.r.ContentLength != 0 {
		x.refuse(http.StatusBadRequest, "unexpected_body", "this method carries no body here")
		return
	}
	fsys := g.Static[x.rp.Spec.Workload]
	if fsys == nil || (x.r.Method != http.MethodGet && x.r.Method != http.MethodHead) {
		x.refuse(http.StatusNotFound, decision.ReasonRouteUnknown, "not found")
		return
	}
	name := strings.TrimPrefix(x.path, "/")
	if x.route.Match == "prefix" {
		name = strings.TrimPrefix(strings.TrimPrefix(x.path, strings.TrimSuffix(x.route.Path, "/")), "/")
	}
	if name == "" {
		name = "index.html"
	}
	// Static names are literal: nothing encoded, nothing hidden.
	if strings.Contains(name, "%") || !fs.ValidPath(name) || strings.HasPrefix(name, ".") || strings.Contains(name, "/.") {
		x.refuse(http.StatusNotFound, decision.ReasonRouteUnknown, "not found")
		return
	}
	f, err := fsys.Open(name)
	if err != nil {
		x.refuse(http.StatusNotFound, decision.ReasonRouteUnknown, "not found")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	rs, seekable := f.(io.ReadSeeker)
	if err != nil || st.IsDir() || !st.Mode().IsRegular() || !seekable {
		x.refuse(http.StatusNotFound, decision.ReasonRouteUnknown, "not found")
		return
	}
	h := x.w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "public, max-age=300")
	g.count("static")
	http.ServeContent(x.w, x.r, name, st.ModTime(), rs)
}

// defaultBackend is used when a backend names no transport. It keeps enough
// idle connections for a busy gateway: with the two of the standard
// transport every request beyond them opens and closes a connection, and
// under load the sockets left in TIME_WAIT use up the local ports. It never
// takes a proxy from the environment: where the application is comes from
// the configuration alone.
var defaultBackend = &http.Transport{
	Proxy:                 nil,
	DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	MaxIdleConns:          4096,
	MaxIdleConnsPerHost:   1024,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   5 * time.Second,
	ResponseHeaderTimeout: 60 * time.Second,
}
