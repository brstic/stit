package run

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/egress"
	"github.com/brstic/stit/internal/identity"
)

// Egress runs the egress proxy until ctx ends.
func Egress(ctx context.Context, cfg *config.Egress, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	id := identity.Gateway(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name)
	// Per-destination budgets are counted per proxy instance.
	pt, err := newPoint(&cfg.Point, id, true, budget.NewMemory(), log)
	if err != nil {
		return err
	}
	p := &egress.Proxy{
		Source:       pt.Runner,
		Events:       func(e audit.Event) { pt.Queue.RecordOrCount(e) },
		MaxBodyBytes: cfg.MaxBodyBytes,
		Timeout:      cfg.Timeout.D(),
		IdleTimeout:  cfg.IdleTimeout.D(),
	}
	if cfg.Resolver != "" {
		addr := cfg.Resolver
		p.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		}}
	}
	raw, err := Listen(cfg.Listen)
	if err != nil {
		return err
	}
	var ln net.Listener = raw
	if cfg.Workload != "" {
		// A sidecar: the loopback listener belongs to one workload.
		workload := cfg.Workload
		p.Since = time.Now().Unix()
		p.Peer = func(*http.Request) (string, error) { return workload, nil }
	} else {
		// Workloads present their certificates; the name comes from there.
		p.Peer = egress.CertPeer(cfg.TrustDomain)
		ln = tls.NewListener(raw, ServerTLS(pt.Leaf, pt.Pool, true, "http/1.1"))
	}
	if p.Peer == nil {
		raw.Close()
		return errors.New("egress: no way to identify workloads")
	}
	g := NewGroup(ctx, log)
	pt.sync(g)
	tracer := newTracer("stit-egress", cfg.Tracing, false)
	defer tracer.Close()
	g.Serve("egress", &http.Server{
		Handler:           tracer.Middleware(p),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// CONNECT tunnels and absolute-form requests are HTTP/1.1.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}, ln)
	if err := g.ServeHealth(cfg.Health, &Health{Ready: pt.ready, Stats: withTraceStats(tracer, p.Counts)}); err != nil {
		return err
	}
	mode := "mutual TLS"
	if cfg.Workload != "" {
		mode = "sidecar for " + cfg.Workload
	}
	log.Info("stit-egress is ready", "identity", id.String(), "mode", mode, "listen", raw.Addr().String(), "version", Version)
	return g.Wait()
}
