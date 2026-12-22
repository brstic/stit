// Package relay is the meeting point of the private access path
// (specification §4.1, contracts §6.2 and §6.3).
//
// Connectors dial out to the relay; nothing listens on the protected network.
// On each such connection the roles invert and the relay speaks HTTP/2 as
// the client. Users reach the relay over TLS and ask for a service by name;
// the relay looks at the grant without consuming it, picks a connector of the
// right organisation and site, and forwards the flow. The connector makes
// the binding decision and is the only component that knows the destination.
//
// The relay holds no policy and no destination addresses. Taking it over
// gives an attacker ciphertext-free access to bytes of flows that pass
// through it (which is why inner TLS or SSH ends on the service) but no way
// to open a flow: that needs a grant bound to a key the relay never sees.
package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/h2connect"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/strictjson"
)

// ALPN is the protocol identifier of the reverse tunnel.
const ALPN = "stit-tunnel/1"

// Refusals the relay adds to those of the connector.
const (
	ReasonNoConnector = "relay_no_connector"
	ReasonOverloaded  = "relay_overloaded"
	ReasonBadRequest  = "relay_bad_request"
	ReasonNoClientKey = "client_certificate_required"
	ReasonClientKey   = "client_key_mismatch"
)

// Hello is what a connector reports about itself.
type Hello struct {
	Instance        string         `json:"instance"`
	Version         string         `json:"version"`
	Tenant          string         `json:"tenant"`
	Environment     string         `json:"environment"`
	Site            string         `json:"site"`
	Revision        int64          `json:"revision"`
	BundleHash      string         `json:"bundleHash"`
	RevocationEpoch int64          `json:"revocationEpoch"`
	LeaseExpires    int64          `json:"leaseExpires"`
	Services        []HelloService `json:"services"`
}

// HelloService is one service a connector can reach.
type HelloService struct {
	Name      string `json:"name"`
	Critical  bool   `json:"critical"`
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
}

// Relay is one relay instance of a zone.
type Relay struct {
	TrustDomain string
	Zone        string
	// Cert is the relay's certificate (spiffe://<td>/relay/<zone>); Pool is
	// the organisation CA.
	Cert tls.Certificate
	Pool *x509.CertPool
	// GrantKeys are the pinned grant issuer keys, used only to refuse
	// garbage before it reaches a connector.
	GrantKeys map[string]grant.TrustedKey
	// MaxFlows bounds the flows through this relay (see admit for who gets
	// the last of them); MaxFlowsPerConnector bounds one connector's.
	MaxFlows int
	// KeylessClients admits users whose TLS client shows no certificate, as
	// older ones do. One that shows another key is refused anyway.
	KeylessClients       bool
	MaxFlowsPerConnector int
	// Capacity is what this relay may pass on, in bytes per second, both
	// directions together. When it is set and more is wanted, the bandwidth is
	// divided (see line). Zero leaves it to the network.
	Capacity int64
	// Weights gives organisations more shares of MaxFlows and Capacity than
	// one.
	Weights map[string]int
	// HelloInterval is how often connectors are asked for their state.
	HelloInterval time.Duration
	// SetupTimeout bounds handshakes and the wait for a connector's answer.
	SetupTimeout time.Duration
	Clock        func() time.Time
	Log          *slog.Logger

	mu      sync.Mutex
	conns   map[string][]*connector // by tenant/env/site
	clients map[net.Conn]struct{}   // hijacked client connections carrying flows
	servers []*http.Server
	closed  bool
	next    uint64
	flows   atomic.Int64
	counts  map[string]int64
	// Flows held now, by organisation and by person.
	byTenant map[string]int64
	byPerson map[person]int64
	line     *line // divides Capacity; made with the first flow
}

type connector struct {
	id    identity.ID
	raw   net.Conn
	cc    *http2.ClientConn
	hello atomic.Pointer[Hello]
	flows atomic.Int64
	since time.Time
}

func (r *Relay) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Relay) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (r *Relay) setupTimeout() time.Duration {
	if r.SetupTimeout > 0 {
		return r.SetupTimeout
	}
	return 15 * time.Second
}

func (r *Relay) count(key string) {
	r.mu.Lock()
	if r.counts == nil {
		r.counts = map[string]int64{}
	}
	r.counts[key]++
	r.mu.Unlock()
}

// Stats returns counters ("flows", "refused:<reason>", "connectors").
func (r *Relay) Stats() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int64{"active": r.flows.Load()}
	for k, v := range r.counts {
		out[k] = v
	}
	n := 0
	for _, cs := range r.conns {
		n += len(cs)
	}
	out["connectors"] = int64(n)
	if r.line != nil {
		out["bandwidth_waits"] = r.line.waited()
	}
	return out
}

// ConnectorView describes a connected connector.
type ConnectorView struct {
	Identity string `json:"identity"`
	Since    int64  `json:"since"`
	Flows    int64  `json:"flows"`
	Hello    *Hello `json:"hello"`
}

// Connectors lists the connectors currently attached.
func (r *Relay) Connectors() []ConnectorView {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ConnectorView
	for _, cs := range r.conns {
		for _, c := range cs {
			out = append(out, ConnectorView{Identity: c.id.String(), Since: c.since.Unix(), Flows: c.flows.Load(), Hello: c.hello.Load()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

func siteKey(tenant, env, site string) string { return tenant + "/" + env + "/" + site }

// ServeTunnel accepts connector connections until the listener is closed.
func (r *Relay) ServeTunnel(ln net.Listener) error {
	cfg := identity.ServerTLS(r.Cert, r.Pool, true, ALPN)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go r.attach(c, cfg)
	}
}

func (r *Relay) attach(raw net.Conn, cfg *tls.Config) {
	tc := tls.Server(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), r.setupTimeout())
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		r.count("tunnel_refused:handshake")
		raw.Close()
		return
	}
	cs := tc.ConnectionState()
	id, err := identity.PeerID(cs, r.TrustDomain)
	// Only a connector may attach, and only speaking the tunnel protocol.
	if err != nil || id.Role != identity.RoleConnector || cs.NegotiatedProtocol != ALPN {
		r.count("tunnel_refused:identity")
		r.log().Warn("tunnel refused", "peer", raw.RemoteAddr().String(), "error", fmt.Sprint(err))
		tc.Close()
		return
	}
	tr := &http2.Transport{ReadIdleTimeout: 15 * time.Second, PingTimeout: 10 * time.Second, StrictMaxConcurrentStreams: true}
	conn := &tunnelConn{Conn: tc}
	cc, err := tr.NewClientConn(conn)
	if err != nil {
		tc.Close()
		return
	}
	c := &connector{id: id, raw: conn, cc: cc, since: r.now()}
	if err := r.refresh(c); err != nil {
		r.count("tunnel_refused:hello")
		r.log().Warn("connector hello failed", "connector", id.String(), "error", err.Error())
		tc.Close()
		return
	}
	key := siteKey(id.Tenant, id.Environment, id.Site)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		tc.Close()
		return
	}
	if r.conns == nil {
		r.conns = map[string][]*connector{}
	}
	// A reconnecting instance replaces its previous connection.
	kept := r.conns[key][:0]
	var stale []*connector
	for _, o := range r.conns[key] {
		if o.id.Name == id.Name {
			stale = append(stale, o)
		} else {
			kept = append(kept, o)
		}
	}
	r.conns[key] = append(kept, c)
	r.mu.Unlock()
	for _, o := range stale {
		o.raw.Close()
	}
	r.count("tunnel_attached")
	r.log().Info("connector attached", "connector", id.String())

	interval := r.HelloInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	// A connector is dropped - and every flow through it with it - only when
	// it is gone or says something it may not: when its connection is
	// closed, when it answers for another identity, or when it has not
	// answered three times in a row. One slow answer under load, or every
	// stream in use by flows, is not a reason to cut thousands of flows.
	failures := 0
	for {
		time.Sleep(interval)
		if r.isClosed() || c.cc.State().Closed {
			break
		}
		err := r.check(c)
		if errors.Is(err, errHelloMismatch) {
			r.log().Warn("connector dropped: hello does not match its certificate", "connector", id.String())
			break
		}
		if err != nil {
			failures++
			r.count("hello_failed")
			if failures >= 3 {
				r.log().Warn("connector dropped: no answer", "connector", id.String(), "error", err.Error())
				break
			}
			continue
		}
		failures = 0
	}
	r.detach(key, c)
}

func (r *Relay) detach(key string, c *connector) {
	r.mu.Lock()
	kept := r.conns[key][:0]
	for _, o := range r.conns[key] {
		if o != c {
			kept = append(kept, o)
		}
	}
	if len(kept) == 0 {
		delete(r.conns, key)
	} else {
		r.conns[key] = kept
	}
	r.mu.Unlock()
	c.raw.Close()
	r.log().Info("connector detached", "connector", c.id.String())
}

func (r *Relay) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

var errHelloMismatch = errors.New("relay: hello does not match the connector's certificate")

// check refreshes the connector's state, or - when every stream it allows
// is taken by flows, so a hello would only queue - checks with an HTTP/2
// PING that it is alive.
func (r *Relay) check(c *connector) error {
	st := c.cc.State()
	if st.MaxConcurrentStreams > 0 && st.StreamsActive+st.StreamsPending >= int(st.MaxConcurrentStreams) {
		ctx, cancel := context.WithTimeout(context.Background(), r.setupTimeout())
		defer cancel()
		return c.cc.Ping(ctx)
	}
	return r.refresh(c)
}

// refresh asks the connector for its state and checks that it speaks for
// the organisation and site its certificate names.
func (r *Relay) refresh(c *connector) error {
	ctx, cancel := context.WithTimeout(context.Background(), r.setupTimeout())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://connector.stit.invalid/stit/v1/hello", nil)
	resp, err := c.cc.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay: hello answered %d", resp.StatusCode)
	}
	var h Hello
	if err := strictjson.UnmarshalLoose(raw, &h); err != nil {
		return err
	}
	if h.Tenant != c.id.Tenant || h.Environment != c.id.Environment || h.Site != c.id.Site || h.Instance != c.id.Name {
		return errHelloMismatch
	}
	c.hello.Store(&h)
	return nil
}

// Broadcast pushes a signed revocation notice to every connector of the
// organisation and returns how many accepted it. It is a fast path only:
// connectors also learn about revocations from the control channel.
func (r *Relay) Broadcast(ctx context.Context, tenant, environment string, notice []byte) (accepted, total int) {
	r.mu.Lock()
	var targets []*connector
	for _, cs := range r.conns {
		for _, c := range cs {
			if c.id.Tenant == tenant && c.id.Environment == environment {
				targets = append(targets, c)
			}
		}
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	var ok atomic.Int64
	for _, c := range targets {
		wg.Add(1)
		go func(c *connector) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(cctx, http.MethodPost, "https://connector.stit.invalid/stit/v1/revocations", bytes.NewReader(notice))
			req.Header.Set("Content-Type", "application/json")
			resp, err := c.cc.RoundTrip(req)
			if err != nil {
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				ok.Add(1)
			}
		}(c)
	}
	wg.Wait()
	return int(ok.Load()), len(targets)
}

// pick chooses a connector for a service, preferring those that report it
// available and spreading flows between them. The flow is counted as the
// connector's; the caller gives it back.
func (r *Relay) pick(tenant, env, site, service string) (*connector, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all := r.conns[siteKey(tenant, env, site)]
	if len(all) == 0 {
		return nil, false
	}
	var ready []*connector
	for _, c := range all {
		if h := c.hello.Load(); h != nil {
			for _, s := range h.Services {
				if s.Name == service && s.Available {
					ready = append(ready, c)
				}
			}
		}
	}
	if len(ready) == 0 {
		// Nobody reports the service available: let a connector say why.
		ready = all
	}
	r.next++
	limit := int64(r.MaxFlowsPerConnector)
	for i := range ready {
		c := ready[(int(r.next)+i)%len(ready)]
		if limit <= 0 || c.flows.Load() < limit {
			c.flows.Add(1)
			return c, true
		}
	}
	return nil, true
}

var serviceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ClientTLS is the configuration of the listener users connect to.
func (r *Relay) ClientTLS() *tls.Config {
	cfg := identity.ServerTLS(r.Cert, r.Pool, false, "h2", "http/1.1")
	// Asked for here and judged in serveClient, against the grant: no
	// authority issues certificates to users.
	cfg.ClientAuth = tls.RequestClientCert
	return cfg
}

// ServeClients serves user connections on a TLS listener until it is closed.
func (r *Relay) ServeClients(ln net.Listener) error {
	streams := &h2connect.Server{
		MaxStreams: maxStreams, HeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute,
		Handler: func(s *h2connect.Stream) { r.serveClient(&streamAnswer{s: s}, s.Request()) },
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(r.serveClient),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(r.log().Handler(), slog.LevelDebug),
		// Over HTTP/1.1 one TLS connection carries one flow, and its
		// half-close is the TLS close_notify. The HTTP/2 server of the
		// library has no half-close at all.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){
			"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) { streams.Serve(c) },
		},
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		ln.Close()
		return http.ErrServerClosed
	}
	r.servers = append(r.servers, srv)
	r.mu.Unlock()
	return srv.Serve(ln)
}

// Close stops the relay the way a lost zone does: no new connections, every
// connector detached, every flow cut. Flows do not survive their relay;
// clients open new ones through another zone and connectors redial.
func (r *Relay) Close() {
	r.mu.Lock()
	r.closed = true
	var raws []net.Conn
	for _, cs := range r.conns {
		for _, c := range cs {
			raws = append(raws, c.raw)
		}
	}
	for c := range r.clients {
		raws = append(raws, c)
	}
	servers := r.servers
	r.servers = nil
	r.mu.Unlock()
	for _, srv := range servers {
		srv.Close()
	}
	for _, c := range raws {
		c.Close()
	}
}

func (r *Relay) track(c net.Conn, add bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !add {
		delete(r.clients, c)
		return true
	}
	if r.closed {
		return false
	}
	if r.clients == nil {
		r.clients = map[net.Conn]struct{}{}
	}
	r.clients[c] = struct{}{}
	return true
}

func (r *Relay) refuse(w http.ResponseWriter, status int, reason string) {
	r.count("refused:" + reason)
	w.Header().Set("Stit-Reason", reason)
	if _, h2 := w.(*streamAnswer); !h2 {
		w.Header().Set("Connection", "close")
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// checkClientKey compares the key proved in the TLS handshake with jkt.
func (r *Relay) checkClientKey(cs *tls.ConnectionState, jkt string) string {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		if r.KeylessClients {
			return ""
		}
		return ReasonNoClientKey
	}
	if key, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey); !ok || jose.Thumbprint(key) != jkt {
		return ReasonClientKey
	}
	return ""
}

func (r *Relay) serveClient(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet && req.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"zone": r.Zone, "connectors": r.Stats()["connectors"]})
		return
	}
	if req.Method != http.MethodConnect {
		r.refuse(w, http.StatusMethodNotAllowed, ReasonBadRequest)
		return
	}
	service, port, err := net.SplitHostPort(req.Host)
	compact, proof := req.Header.Get("Stit-Grant"), req.Header.Get("Stit-Proof")
	if err != nil || port != "443" || !serviceName.MatchString(service) || len(req.Header.Values("Stit-Grant")) != 1 || len(req.Header.Values("Stit-Proof")) != 1 {
		r.refuse(w, http.StatusBadRequest, ReasonBadRequest)
		return
	}
	// Look at the grant without consuming it: enough to route, and to turn
	// away what no connector would accept.
	tok, err := jose.Parse(compact, grant.TypGrant)
	var peek struct {
		Audience string `json:"aud"`
	}
	if err == nil {
		err = strictjson.UnmarshalLoose(tok.Payload, &peek)
	}
	site, isConnector := strings.CutPrefix(peek.Audience, "connector:")
	if err != nil || !isConnector || site == "" {
		r.refuse(w, http.StatusForbidden, string(grant.ReasonMalformed))
		return
	}
	v := grant.Verifier{Audience: peek.Audience, Trusted: r.GrantKeys, Clock: r.Clock}
	claims, err := v.Inspect(compact, grant.Expect{Service: service, Operation: "connect"})
	if err == nil {
		_, err = v.CheckProof(compact, proof, claims)
	}
	if err != nil {
		r.refuse(w, http.StatusForbidden, string(grant.ReasonOf(err)))
		return
	}
	// The connection itself has to be that of the key the grant is bound to:
	// a grant and a proof caught on the way are of no use on another one.
	if reason := r.checkClientKey(req.TLS, claims.Confirm.JKT); reason != "" {
		r.refuse(w, http.StatusForbidden, reason)
		return
	}
	if !r.admit(claims.Tenant, claims.Subject) {
		r.refuse(w, http.StatusTooManyRequests, ReasonOverloaded)
		return
	}
	defer r.release(claims.Tenant, claims.Subject)
	c, any := r.pick(claims.Tenant, claims.Environment, site, service)
	if c == nil {
		if any {
			r.refuse(w, http.StatusTooManyRequests, ReasonOverloaded)
		} else {
			r.refuse(w, http.StatusServiceUnavailable, ReasonNoConnector)
		}
		return
	}
	defer c.flows.Add(-1)

	flow := grant.NewID()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	sent := watch(pr)
	up, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+service+".stit.invalid:443", sent)
	up.Header.Set("stit-service", service)
	up.Header.Set("stit-grant", compact)
	up.Header.Set("stit-proof", proof)
	up.Header.Set("stit-flow", flow)
	timer := time.AfterFunc(r.setupTimeout(), cancel)
	resp, err := c.cc.RoundTrip(up)
	timer.Stop()
	if err != nil {
		pw.Close()
		r.refuse(w, http.StatusServiceUnavailable, ReasonNoConnector)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		pw.Close()
		reason := resp.Header.Get("stit-reason")
		if reason == "" {
			reason = "connector_refused"
		}
		// The connector's verdict is passed on unchanged.
		r.refuse(w, resp.StatusCode, reason)
		return
	}
	conn, from, err := accept(w, flow)
	if err != nil {
		pw.Close()
		return
	}
	defer conn.Close()
	if !r.track(conn, true) {
		pw.Close()
		return
	}
	defer r.track(conn, false)
	r.count("flows")
	r.log().Info("flow opened", "flow", flow, "service", service, "tenant", claims.Tenant, "subject", claims.Subject, "connector", c.id.Name)

	turns := r.joinLine(claims.Tenant, claims.Subject)
	if turns != nil {
		defer turns.leave()
	}
	done := make(chan struct{})
	go func() {
		// User to service. The end of the user's stream becomes the end of
		// the request body (END_STREAM), which the connector turns into FIN.
		err := turns.copy(ctx, pw, from)
		if err != nil {
			pw.CloseWithError(err)
		} else {
			pw.Close()
		}
		close(done)
	}()
	// Service to user. A clean end is passed on as END_STREAM or as a TLS
	// close_notify; a cut (revocation, expiry, lost lease) as a reset,
	// so the user's side can tell the two apart.
	received := &rest{body: resp.Body}
	go func() {
		select {
		case <-sent.ended:
			if received.take() != nil {
				// Cut: also for a user who does not read.
				cancel()
				cut(conn)
			}
		case <-ctx.Done():
		}
	}()
	err = turns.copy(ctx, conn, received)
	if err == nil {
		conn.CloseWrite()
		select {
		case <-done:
		case <-ctx.Done():
		}
		// Returning resets what is not sent yet, and the transport may still
		// be waiting for the service to take the last bytes.
		select {
		case <-sent.finished:
		case <-ctx.Done():
		}
	} else {
		cut(conn)
	}
	r.log().Info("flow closed", "flow", flow, "forced", err != nil)
}
