package lab

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/identity"
)

// Edge is a public gateway of the lab: its own certificate, its own policy
// runner syncing with the control plane over mutual TLS, a TLS listener.
type Edge struct {
	Addr    string
	Host    string
	Gateway *gateway.Gateway
	Runner  *enforce.Runner
	Events  chan audit.Event
	// Stop takes the gateway away: listener and connections closed.
	Stop func()
}

// PublicHost is the host name of the example's public routes.
const PublicHost = "shop.workshop.example"

// StartGateway starts a public gateway named name in front of backends
// (keyed by workload).
func (l *Lab) StartGateway(name string, backends map[string]gateway.Backend, secrets func(string) ([]byte, bool)) (*Edge, error) {
	return l.startGateway(name, 1, backends, secrets)
}

// startGateway starts one of n gateways of the same public address.
func (l *Lab) startGateway(name string, n int, backends map[string]gateway.Backend, secrets func(string) ([]byte, bool)) (*Edge, error) {
	id := identity.Gateway(TrustDomain, Tenant, Environment, name)
	leaf, err := l.CA.Issue(id, 12*time.Hour, PublicHost, "127.0.0.1")
	if err != nil {
		return nil, err
	}
	run := &enforce.Runner{ID: id, Version: "1.0.0", Trust: l.H.Trust, Ledger: budget.Share{Ledger: budget.NewMemory(), N: n}, Wait: 2,
		Transport: enforce.HTTPTransport("https://"+l.ControlAddr, identity.ClientTLS(&leaf.TLS, l.CA.Pool(), TrustDomain, identity.RoleControl, ""))}
	ctx, cancel := context.WithCancel(context.Background())
	l.closers = append(l.closers, cancel)
	if err := run.Once(ctx); err != nil {
		return nil, err
	}
	go run.Run(ctx)
	e := &Edge{Host: PublicHost, Runner: run, Events: make(chan audit.Event, 1024)}
	e.Gateway = &gateway.Gateway{
		Source: run, Auth: l.H.Tokens, Backends: backends, Secrets: secrets, Scheme: "https",
		Quarantine: &gateway.Quarantine{Dir: filepath.Join(l.Dir, name, "quarantine"), Published: filepath.Join(l.Dir, name, "published")},
		Events: func(ev audit.Event) {
			select {
			case e.Events <- ev:
			default:
			}
		},
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	e.Addr = raw.Addr().String()
	srv := &http.Server{Handler: e.Gateway, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		ErrorLog: slog.NewLogLogger(l.Log.Handler(), slog.LevelDebug)}
	gateway.Configure(srv)
	// TLS first, then the strict framing check on what the client really sent.
	go srv.Serve(&gateway.Listener{Listener: tls.NewListener(raw, identity.ServerTLS(leaf.TLS, l.CA.Pool(), false, "h2", "http/1.1")), MaxHeaderBytes: 16 << 10, MaxConns: 1024})
	e.Stop = func() { cancel(); srv.Close() }
	l.closers = append(l.closers, e.Stop)
	return e, nil
}

// SetDestination rewrites the destination of one service in policy source.
// It is meant for Options.Edit, to put a real server behind a service.
func SetDestination(src, service, addr string) string {
	re := regexp.MustCompile(`(?s)(kind: Service\s+metadata:\s*\{[^}]*name:\s*` + regexp.QuoteMeta(service) + `\}.*?destination:\s*)\S+`)
	return re.ReplaceAllString(src, "${1}"+addr)
}
