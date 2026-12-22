package run

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
)

// loadSecrets reads every configured secret once at start. A secret that
// cannot be read is an error then, not a refused webhook later.
func loadSecrets(src map[string]config.SecretSource, env config.Getenv) (map[string][]byte, error) {
	out := map[string][]byte{}
	for ref, s := range src {
		var v []byte
		if s.Env != "" {
			v = []byte(env(s.Env))
			if len(v) == 0 {
				return nil, fmt.Errorf("secret %q: environment variable %s is empty", ref, s.Env)
			}
		} else {
			if _, err := keyFileSafe(s.File); err != nil {
				return nil, fmt.Errorf("secret %q: %w", ref, err)
			}
			raw, err := os.ReadFile(s.File)
			if err != nil {
				return nil, fmt.Errorf("secret %q: %w", ref, err)
			}
			v = []byte(strings.TrimRight(string(raw), "\r\n"))
			if len(v) == 0 {
				return nil, fmt.Errorf("secret %q: %s is empty", ref, s.File)
			}
		}
		out[ref] = v
	}
	return out, nil
}

// backendTransport never uses a proxy from the environment: where the
// application is comes from the configuration alone. The idle pool is sized
// for a busy gateway; a small pool turns load into connection churn and
// exhausts local ports with sockets in TIME_WAIT.
func backendTransport(tlsConfig *tls.Config) *http.Transport {
	return &http.Transport{
		TLSClientConfig: tlsConfig, Proxy: nil, ForceAttemptHTTP2: false,
		DialContext:  (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns: 4096, MaxIdleConnsPerHost: 1024, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 60 * time.Second,
	}
}

// revocable is the way to an application whose certificate may be revoked.
type revocable struct {
	*http.Transport
	void func(issuedAt int64) bool
	// issued is when the certificate of the newest connection was issued.
	issued atomic.Int64
}

// refuseRevoked makes connections with tc end at a revoked certificate, and
// closes the ones that were open when it was revoked.
func refuseRevoked(tc *tls.Config, name string, list func() *revocation.List) *revocable {
	t := &revocable{void: func(at int64) bool { return list().WorkloadVoid(name, at) }}
	verify := tc.VerifyConnection
	tc.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		at := identity.IssuedAt(&cs)
		if t.void(at) {
			return errors.New("the certificate of the workload is revoked")
		}
		t.issued.Store(at)
		return nil
	}
	t.Transport = backendTransport(tc)
	return t
}

func (t *revocable) RoundTrip(r *http.Request) (*http.Response, error) {
	if at := t.issued.Load(); at != 0 && t.void(at) {
		t.CloseIdleConnections()
	}
	return t.Transport.RoundTrip(r)
}

// GatewayInstance is a configured gateway and the enforcement point that
// keeps its policy current.
type GatewayInstance struct {
	Gateway *gateway.Gateway
	point   *point
	ID      identity.ID
}

// Sync runs the policy sync in g.
func (gi *GatewayInstance) Sync(g *Group) { gi.point.sync(g) }

// Ready is the readiness of the gateway's enforcement point.
func (gi *GatewayInstance) Ready(ctx context.Context) (bool, map[string]any) {
	return gi.point.ready(ctx)
}

// BuildGateway prepares a gateway from its configuration without serving it:
// stit-gateway serves it as HTTP, the gRPC ext_authz service as Envoy's
// authorization service.
func BuildGateway(ctx context.Context, cfg *config.Gateway, env config.Getenv, log *slog.Logger) (*GatewayInstance, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	id := identity.Gateway(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name)
	// Budgets of public routes are counted per gateway, each with its part.
	pt, err := newPoint(&cfg.Point, id, true, budget.Share{Ledger: budget.NewMemory(), N: cfg.Instances}, log)
	if err != nil {
		return nil, err
	}
	secrets, err := loadSecrets(cfg.Secrets, env)
	if err != nil {
		return nil, err
	}
	proxies, err := cfg.Proxies()
	if err != nil {
		return nil, err
	}
	gw := &gateway.Gateway{
		Source: pt.Runner, Backends: map[string]gateway.Backend{}, Static: map[string]fs.FS{},
		Secrets:        func(ref string) ([]byte, bool) { v, ok := secrets[ref]; return v, ok },
		TrustedProxies: proxies, Scheme: cfg.Scheme,
		Events:      func(e audit.Event) { pt.Queue.RecordOrCount(e) },
		BodyTimeout: cfg.BodyTimeout.D(), BackendTimeout: cfg.BackendTimeout.D(),
		DecideOnly: cfg.ExtAuthz,
	}
	if gw.Scheme == "" {
		gw.Scheme = "https"
	}
	if t := cfg.SecurityTxt; t != nil {
		day, err := time.Parse(time.DateOnly, t.Expires)
		if err != nil {
			return nil, err
		}
		gw.SecurityTxt = &gateway.SecurityTxt{Contact: t.Contact, Expires: day, Policy: t.Policy, Encryption: t.Encryption, Languages: t.Languages}
		switch left := time.Until(day); {
		case left <= 0:
			log.Warn("securityTxt has expired and is not served: check the contacts and set a new day", "expires", t.Expires)
		case left < 30*24*time.Hour:
			log.Warn("securityTxt expires soon", "expires", t.Expires)
		}
	}
	if cfg.Auth.OIDC != nil {
		v, err := oidcAuth(ctx, *cfg.Auth.OIDC, log)
		if err != nil {
			return nil, err
		}
		gw.Auth = v
	} else {
		log.Warn("auth.oidc is not set: no request is authenticated, only anonymous routes are served")
	}
	for name, b := range cfg.Backends {
		u, err := url.Parse(b.URL)
		if err != nil {
			return nil, err
		}
		be := gateway.Backend{URL: strings.TrimSuffix(b.URL, "/")}
		switch {
		case b.MTLS:
			// The application must hold the workload certificate of this name.
			tc := ClientTLS(pt.Leaf, pt.Pool, cfg.TrustDomain, identity.RoleWorkload, name, "http/1.1")
			be.Transport = refuseRevoked(tc, name, pt.Runner.Revoked)
			host := u.Host
			if u.Port() == "" {
				host = net.JoinHostPort(u.Hostname(), "443")
			}
			be.Dial = func(ctx context.Context) (net.Conn, error) {
				return (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tc}).DialContext(ctx, "tcp", host)
			}
		case u.Scheme == "https":
			be.Transport = backendTransport(&tls.Config{MinVersion: tls.VersionTLS12})
		default:
			if !config.IsLoopback(net.JoinHostPort(u.Hostname(), "80")) {
				log.Warn("backend is reached over plain HTTP outside loopback; use mtls", "workload", name)
			}
			be.Transport = backendTransport(nil)
		}
		gw.Backends[name] = be
	}
	for name, dir := range cfg.Static {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return nil, fmt.Errorf("static.%s: %s is not a directory", name, dir)
		}
		gw.Static[name] = os.DirFS(dir)
	}
	if cfg.Quarantine.Dir != "" {
		for _, d := range []string{cfg.Quarantine.Dir, cfg.Quarantine.Published} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
		}
		gw.Quarantine = &gateway.Quarantine{Dir: cfg.Quarantine.Dir, Published: cfg.Quarantine.Published}
	}
	return &GatewayInstance{Gateway: gw, point: pt, ID: id}, nil
}

// HTTP3 is what a server of HTTP/3 needs from the gateway it belongs to.
type HTTP3 struct {
	Listen      string
	Certificate func() *tls.Certificate
	// Limits is the listener of the same gateway over TCP: connections of
	// both count against one limit.
	Limits  *gateway.Listener
	Handler http.Handler
	Log     *slog.Logger
}

// Gateway runs the public HTTP gateway until ctx ends.
func Gateway(ctx context.Context, cfg *config.Gateway, env config.Getenv, log *slog.Logger) error {
	return GatewayHTTP3(ctx, cfg, env, log, nil)
}

// GatewayHTTP3 is Gateway with a server of HTTP/3 beside it. listen opens the
// UDP side and returns what serves it until its context ends. The library for
// QUIC is large and reads what anybody sends, so only the program that has
// asked for it contains it.
func GatewayHTTP3(ctx context.Context, cfg *config.Gateway, env config.Getenv, log *slog.Logger, listen func(HTTP3) (serve func(context.Context) error, err error)) error {
	if cfg.HTTP3 != nil && listen == nil {
		return errors.New("http3 is served by stit-gateway-http3, not by stit-gateway")
	}
	if cfg.XDS != nil {
		return errors.New("xds is served by stit-extauthz, not by stit-gateway")
	}
	gi, err := BuildGateway(ctx, cfg, env, log)
	if err != nil {
		return err
	}
	gw, pt, id := gi.Gateway, gi.point, gi.ID
	raw, err := Listen(cfg.Listen)
	if err != nil {
		return err
	}
	var ln net.Listener = raw
	var certificate func() *tls.Certificate
	if cfg.TLS.Set() {
		cert, err := LoadKeypair(cfg.TLS)
		if err != nil {
			raw.Close()
			return err
		}
		cert.Log = log
		certificate = cert.Get
		ln = tls.NewListener(raw, &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"},
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.Get(), nil }})
	} else if len(gw.TrustedProxies) == 0 && !config.IsLoopback(cfg.Listen) {
		return errors.New("listen: without tls the gateway must sit behind a TLS terminating proxy listed in trustedProxies")
	}

	g := NewGroup(ctx, log)
	pt.sync(g)
	// The public side never continues a trace an outside caller sends.
	tracer := newTracer("stit-gateway", cfg.Tracing, true)
	defer tracer.Close()
	handler := tracer.Middleware(gw)
	public := &gateway.Listener{Listener: ln, MaxHeaderBytes: cfg.MaxHeaderBytes, MaxConns: cfg.MaxConns}
	if h3 := cfg.HTTP3; h3 != nil {
		serve, err := listen(HTTP3{Listen: h3.Listen, Certificate: certificate, Limits: public, Handler: handler, Log: log})
		if err != nil {
			raw.Close()
			return err
		}
		g.Go("http3", serve)
		// Clients learn of HTTP/3 from an answer over TCP.
		next, offer := handler, fmt.Sprintf(`h3=":%d"; ma=86400`, h3.PublicPort())
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", offer)
			next.ServeHTTP(w, r)
		})
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: cfg.MaxHeaderBytes,
	}
	gateway.Configure(srv)
	g.Serve("public", srv, public)
	if err := g.ServeHealth(cfg.Health, &Health{Ready: pt.ready, Stats: withTraceStats(tracer, gw.Stats)}); err != nil {
		return err
	}
	log.Info("stit-gateway is ready", "identity", id.String(), "backends", len(gw.Backends), "tls", cfg.TLS.Set(), "http3", cfg.HTTP3 != nil, "version", Version)
	return g.Wait()
}
