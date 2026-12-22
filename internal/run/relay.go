package run

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/relay"
)

// Relay runs one relay of a zone until ctx ends.
func Relay(ctx context.Context, cfg *config.Relay, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	trust, err := keys.LoadTrust(cfg.Trust)
	if err != nil {
		return err
	}
	if trust.TrustDomain != cfg.TrustDomain {
		return errors.New("the trust file belongs to trust domain " + trust.TrustDomain + ", the configuration says " + cfg.TrustDomain)
	}
	gk, err := trust.GrantKeys()
	if err != nil {
		return err
	}
	if len(gk) == 0 {
		return errors.New("the trust file pins no grant key")
	}
	pool, err := LoadPool(cfg.TLS.CA)
	if err != nil {
		return err
	}
	leaf, err := LoadKeypair(cfg.TLS)
	if err != nil {
		return err
	}
	if err := leaf.Expect(identity.Relay(cfg.TrustDomain, cfg.Zone)); err != nil {
		return err
	}
	// The relay takes its certificate by value: a rotated certificate is
	// picked up by a restart (connectors redial on their own).
	r := &relay.Relay{
		TrustDomain: cfg.TrustDomain, Zone: cfg.Zone, Cert: *leaf.Get(), Pool: pool, GrantKeys: gk,
		MaxFlows: cfg.MaxFlows, MaxFlowsPerConnector: cfg.MaxFlowsPerConnector, Weights: cfg.Weights,
		KeylessClients: cfg.Clients.AllowKeyless,
		Capacity:       int64(cfg.MaxMegabitsPerSecond) * 1_000_000 / 8,
		HelloInterval:  cfg.HelloInterval.D(), SetupTimeout: cfg.SetupTimeout.D(), Log: log,
	}
	tunnelLn, err := Listen(cfg.Tunnel.Listen)
	if err != nil {
		return err
	}
	clientRaw, err := Listen(cfg.Clients.Listen)
	if err != nil {
		tunnelLn.Close()
		return err
	}
	clientLn := tls.NewListener(clientRaw, r.ClientTLS())

	g := NewGroup(ctx, log)
	serve := func(name string, ln net.Listener, fn func(net.Listener) error) {
		log.Info("listening", "listener", name, "address", ln.Addr().String(), "tls", true)
		g.Go(name, func(context.Context) error { return fn(ln) })
		// Closing the listener ends the accept loop; flows in progress end
		// with the process.
		g.OnStop(func() { ln.Close() })
	}
	serve("tunnel", tunnelLn, r.ServeTunnel)
	serve("clients", clientLn, r.ServeClients)
	if err := g.ServeHealth(cfg.Health, &Health{Stats: r.Stats}); err != nil {
		return err
	}
	log.Info("stit-relay is ready", "zone", cfg.Zone, "notAfter", leaf.Get().Leaf.NotAfter, "version", Version)
	return g.Wait()
}
