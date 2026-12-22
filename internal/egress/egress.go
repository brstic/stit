// Package egress is the enforcement point for connections a workload opens
// itself.
//
// The starting state is refusal. A workload reaches the outside only through
// this proxy, and the proxy lets through what the workload's EgressPolicy
// names: a registered service, or a host and port, optionally narrowed to
// methods and paths. Being called from the outside gives the workload no
// right to call out.
//
// Three things are decided here and nowhere else:
//
//   - Names are resolved by the proxy. The workload needs no DNS, and what a
//     name resolved to is checked on every new connection: every address in
//     the answer has to be acceptable, and the connection goes to exactly
//     the address that was checked. A public name that points at a private,
//     link-local or metadata address is refused.
//   - A rule that restricts methods or paths cannot be honoured through a
//     blind tunnel, so CONNECT is refused for such a destination. The
//     workload sends the request itself in plain form to the proxy, and the
//     proxy speaks TLS to the destination. Without that, only network
//     information would be available.
//   - Redirects are not followed. The workload sees the redirect and has to
//     ask again; the new destination is checked like any other.
package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/netguard"
)

// Resolver turns a name into addresses. The default is the system resolver;
// deployments point it at the resolver they control.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Proxy is an HTTP forward proxy for workloads.
type Proxy struct {
	Source enforce.Source
	// Peer names the workload that sent a request. It must come from
	// something the workload cannot choose: the verified client certificate
	// (CertPeer) or the listener the request arrived on.
	Peer func(*http.Request) (string, error)
	// Resolver resolves host names. Nil uses the system resolver.
	Resolver Resolver
	// Dial opens the outbound connection to a checked address. Nil dials
	// TCP with a ten second timeout.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Roots verify destinations when the proxy speaks TLS for the workload.
	// Nil uses the system roots.
	Roots *x509.CertPool
	// Events receives one record per decision.
	Events func(audit.Event)
	// MaxBodyBytes bounds a forwarded request body (default 1 MiB).
	MaxBodyBytes int64
	// Timeout bounds a forwarded exchange (default 30 s). IdleTimeout ends
	// a tunnel that carries nothing (default 5 min).
	Timeout     time.Duration
	IdleTimeout time.Duration

	// Since is the unix time a sidecar started: without a certificate to look
	// at, a revoked workload comes back when both are started again.
	Since int64

	mu     sync.Mutex
	counts map[string]int64
}

// CertPeer reads the workload from the verified client certificate.
func CertPeer(trustDomain string) func(*http.Request) (string, error) {
	return func(r *http.Request) (string, error) {
		if r.TLS == nil {
			return "", errors.New("egress: the proxy requires mutual TLS")
		}
		id, err := identity.PeerID(*r.TLS, trustDomain)
		if err != nil {
			return "", err
		}
		if id.Role != identity.RoleWorkload {
			return "", fmt.Errorf("egress: %s is not a workload", id)
		}
		return id.Name, nil
	}
}

// Counts returns how many requests ended with each outcome.
func (p *Proxy) Counts() map[string]int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int64, len(p.counts))
	for k, v := range p.counts {
		out[k] = v
	}
	return out
}

func (p *Proxy) count(key string) {
	p.mu.Lock()
	if p.counts == nil {
		p.counts = map[string]int64{}
	}
	p.counts[key]++
	p.mu.Unlock()
}

type refusal struct {
	status int
	code   string
	detail string
	retry  time.Duration
}

func (p *Proxy) refuse(w http.ResponseWriter, workload, target string, f refusal) {
	p.count(f.code)
	if p.Events != nil {
		p.Events(audit.Event{Type: "egress.deny", Subject: "workload:" + workload, Reason: f.code, Detail: map[string]any{"workload": workload, "target": target, "detail": f.detail}})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Stit-Reason", f.code)
	w.Header().Set("Cache-Control", "no-store")
	if f.retry > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((f.retry+time.Second-1)/time.Second)))
	}
	w.WriteHeader(f.status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": f.code, "status": f.status}})
}

func fromDecision(d decision.Decision) refusal {
	f := refusal{status: http.StatusForbidden, code: d.Reason, detail: d.Stage, retry: d.RetryAfter}
	switch d.Reason {
	case decision.ReasonBudget:
		f.status = http.StatusTooManyRequests
	case decision.ReasonPolicyExpired, decision.ReasonDependency:
		f.status = http.StatusServiceUnavailable
	}
	return f
}

// target is a destination that passed every check.
type target struct {
	// addr is what gets dialled: the checked address, never a name.
	addr string
	// name is the host for TLS and the Host header.
	name string
	// networkOnly is set when the rule narrows methods or paths and none
	// were available to check.
	networkOnly bool
	service     bool
	rule        string
}

func splitTarget(hostport, defaultPort string) (string, int, bool) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = hostport, defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || host == "" {
		return "", 0, false
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), n, true
}

// authorize decides one outbound connection and returns where to dial.
func (p *Proxy) authorize(ctx context.Context, act *enforce.Active, workload, host string, port int, method, path string) (*target, *refusal) {
	// A registered service is addressed by its name; where it lives comes
	// from the registry, not from DNS.
	if _, ok := act.Set.Services[host]; ok {
		d := act.Engine.AuthorizeEgress(ctx, decision.EgressRequest{Workload: workload, Service: host, Port: port, Method: method, Path: path})
		if !d.Allow {
			f := fromDecision(d.Decision)
			return nil, &f
		}
		return &target{addr: d.Destination, name: host, service: true, rule: d.Policy}, nil
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		// Nothing is resolved for a name no rule could match: the proxy is
		// not a way to ask the resolver questions.
		probe := act.Engine.AuthorizeEgress(ctx, decision.EgressRequest{Workload: workload, Host: host, Port: port, Method: method, Path: path})
		// "Denied at the object stage" is the engine saying: a rule matches
		// this name and port, show me the address.
		if probe.Reason != decision.ReasonEgress || probe.Stage != decision.StageObject {
			f := fromDecision(probe.Decision)
			return nil, &f
		}
		r := p.Resolver
		if r == nil {
			r = net.DefaultResolver
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		found, err := r.LookupNetIP(rctx, "ip", host)
		cancel()
		if err != nil || len(found) == 0 {
			return nil, &refusal{status: http.StatusBadGateway, code: "name_not_resolved", detail: host}
		}
		addrs = found
	}
	// Every address of the answer has to be acceptable, not just the one
	// that happens to be used: an answer that mixes a public and an
	// internal address is how a name is turned against an allow list.
	for i, a := range addrs {
		a = a.Unmap()
		addrs[i] = a
		if netguard.Protected(a) || netguard.Internal(a) {
			return nil, &refusal{status: http.StatusForbidden, code: decision.ReasonEgressProtected, detail: fmt.Sprintf("%s resolves to a %s address", host, netguard.Classify(a))}
		}
	}
	d := act.Engine.AuthorizeEgress(ctx, decision.EgressRequest{Workload: workload, Host: host, IP: addrs[0].String(), Port: port, Method: method, Path: path})
	if !d.Allow {
		f := fromDecision(d.Decision)
		return nil, &f
	}
	return &target{addr: netip.AddrPortFrom(addrs[0], uint16(port)).String(), name: host, networkOnly: d.NetworkOnly, rule: d.Policy}, nil
}

func (p *Proxy) dial(ctx context.Context, addr string) (net.Conn, error) {
	if p.Dial != nil {
		return p.Dial(ctx, "tcp", addr)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
}

// ServeHTTP implements the proxy.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.Peer == nil {
		p.refuse(w, "", r.Host, refusal{status: http.StatusProxyAuthRequired, code: "identity_required"})
		return
	}
	workload, err := p.Peer(r)
	if err != nil || workload == "" {
		p.refuse(w, "", r.Host, refusal{status: http.StatusProxyAuthRequired, code: "identity_required"})
		return
	}
	act := p.Source.Current()
	if act == nil {
		p.refuse(w, workload, r.Host, refusal{status: http.StatusServiceUnavailable, code: "no_policy"})
		return
	}
	issued := identity.IssuedAt(r.TLS)
	if r.TLS == nil {
		issued = p.Since // a sidecar: one workload, started with it
	}
	if p.Source.Revoked().WorkloadVoid(workload, issued) {
		p.refuse(w, workload, r.Host, refusal{status: http.StatusForbidden, code: "workload_revoked"})
		return
	}
	if r.Method == http.MethodConnect {
		p.connect(w, r, act, workload, issued)
		return
	}
	p.forward(w, r, act, workload)
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, act *enforce.Active, workload string, issued int64) {
	host, port, ok := splitTarget(r.Host, "")
	if !ok {
		p.refuse(w, workload, r.Host, refusal{status: http.StatusBadRequest, code: "target_malformed"})
		return
	}
	t, f := p.authorize(r.Context(), act, workload, host, port, "", "")
	if f != nil {
		p.refuse(w, workload, r.Host, *f)
		return
	}
	if t.networkOnly {
		// The rule says which methods and paths; inside a tunnel the proxy
		// would see neither.
		p.refuse(w, workload, r.Host, refusal{status: http.StatusForbidden, code: "method_control_required", detail: "the rule for this destination restricts methods or paths; send the request to the proxy in plain form"})
		return
	}
	up, err := p.dial(r.Context(), t.addr)
	if err != nil {
		p.refuse(w, workload, r.Host, refusal{status: http.StatusBadGateway, code: "destination_unreachable", detail: err.Error()})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		p.refuse(w, workload, r.Host, refusal{status: http.StatusInternalServerError, code: "tunnel_unavailable"})
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	p.count("connect")
	if p.Events != nil {
		p.Events(audit.Event{Type: "egress.connect", Subject: "workload:" + workload, Reason: "ok", Detail: map[string]any{"workload": workload, "target": r.Host, "address": t.addr, "policy": t.rule}})
	}
	io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	idle := p.IdleTimeout
	if idle <= 0 {
		idle = 5 * time.Minute
	}
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, r io.Reader) {
		buf := make([]byte, 32<<10)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			n, err := r.Read(buf)
			if n > 0 {
				dst.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}
	go pipe(up, conn, rw.Reader)
	go pipe(conn, up, up)
	// A tunnel outlives the request that opened it, so it is asked again.
	watch := time.NewTicker(time.Second)
	defer watch.Stop()
	for open := true; open; {
		select {
		case <-done:
			open = false
		case <-watch.C:
			if p.Source.Revoked().WorkloadVoid(workload, issued) {
				p.count("tunnel_revoked")
				if p.Events != nil {
					p.Events(audit.Event{Type: "egress.cut", Subject: "workload:" + workload, Reason: "workload_revoked", Detail: map[string]any{"workload": workload, "target": r.Host}})
				}
				conn.Close()
				up.Close()
				<-done
				open = false
			}
		}
	}
	conn.Close()
	up.Close()
	<-done
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, act *enforce.Active, workload string) {
	if !r.URL.IsAbs() || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		p.refuse(w, workload, r.Host, refusal{status: http.StatusBadRequest, code: "absolute_url_required"})
		return
	}
	// One reading of the path, the same here and at the destination.
	if r.URL.RawPath != "" || r.URL.User != nil || strings.ContainsAny(r.URL.Path, "\\\x00") {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusBadRequest, code: "path_ambiguous"})
		return
	}
	if r.Header.Get("Upgrade") != "" {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusBadRequest, code: "upgrade_not_forwarded"})
		return
	}
	def := "80"
	if r.URL.Scheme == "https" {
		def = "443"
	}
	host, port, ok := splitTarget(r.URL.Host, def)
	if !ok {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusBadRequest, code: "target_malformed"})
		return
	}
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	t, f := p.authorize(r.Context(), act, workload, host, port, r.Method, path)
	if f != nil {
		p.refuse(w, workload, r.URL.Host, *f)
		return
	}
	limit := p.MaxBodyBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	if r.ContentLength > limit {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusRequestEntityTooLarge, code: "body_too_large"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusRequestEntityTooLarge, code: "body_too_large"})
		return
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	// TLS towards the destination is the proxy's: port 443 (or an https
	// URL) means the workload's plain request leaves encrypted and the
	// destination's certificate is checked against its name here.
	secure := r.URL.Scheme == "https" || port == 443
	tr := &http.Transport{
		DialContext:           func(ctx context.Context, _, _ string) (net.Conn, error) { return p.dial(ctx, t.addr) },
		TLSClientConfig:       &tls.Config{RootCAs: p.Roots, ServerName: t.name, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		Proxy:                 nil,
	}
	defer tr.CloseIdleConnections()
	scheme := "http"
	if secure {
		scheme = "https"
	}
	out, err := http.NewRequestWithContext(ctx, r.Method, (&url.URL{Scheme: scheme, Host: r.URL.Host, Path: path, RawQuery: r.URL.RawQuery}).String(), bytes.NewReader(body))
	if err != nil {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusBadRequest, code: "target_malformed"})
		return
	}
	out.Host = r.URL.Host
	out.ContentLength = int64(len(body))
	for k, vs := range r.Header {
		out.Header[k] = append([]string(nil), vs...)
	}
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	// RoundTrip, not a client: a redirect goes back to the workload.
	resp, err := tr.RoundTrip(out)
	if err != nil {
		p.refuse(w, workload, r.URL.Host, refusal{status: http.StatusBadGateway, code: "destination_unreachable", detail: err.Error()})
		return
	}
	defer resp.Body.Close()
	p.count("request")
	if p.Events != nil {
		p.Events(audit.Event{Type: "egress.request", Subject: "workload:" + workload, Reason: "ok", Detail: map[string]any{"workload": workload, "target": r.URL.Host, "address": t.addr, "method": r.Method, "path": path, "status": resp.StatusCode, "policy": t.rule}})
	}
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	for _, h := range hopHeaders {
		w.Header().Del(h)
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
