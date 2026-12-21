package run

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
)

// LicenseSigner runs the isolated licence signer until ctx ends. It answers
// only the licence brokers named in its configuration, and it signs only
// what a payment confirmation of the pinned ledger entitles to.
func LicenseSigner(ctx context.Context, cfg *config.LicenseSigner, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	key, err := loadKey(cfg.Vault, cfg.HSM, cfg.KeyDir, keys.Entitle)
	if err != nil {
		return fmt.Errorf("entitlement key: %w (create it with `stit keys generate --licensing`)", err)
	}
	lk, err := keyMap(cfg.LedgerKeys, cfg.LedgerKeysFile)
	if err != nil {
		return fmt.Errorf("ledgerKeys: %w", err)
	}
	ledgerKeys, err := decodePublicMap(lk)
	if err != nil {
		return fmt.Errorf("ledgerKeys: %w", err)
	}
	allowed := map[string]bool{}
	for _, a := range cfg.Allow {
		id, err := identity.Parse(a)
		if err != nil || id.Role != identity.RoleBroker {
			return fmt.Errorf("allow: %q is not the SPIFFE id of a broker", a)
		}
		allowed[id.String()] = true
	}
	pool, err := LoadPool(cfg.TLS.CA)
	if err != nil {
		return err
	}
	leaf, err := LoadKeypair(cfg.TLS)
	if err != nil {
		return err
	}
	leaf.Log = log
	id, err := leaf.ID(cfg.TrustDomain)
	if err != nil || id.Role != identity.RoleSigner {
		return fmt.Errorf("tls.cert must carry spiffe://%s/signer/<name>", cfg.TrustDomain)
	}
	journal, err := OpenStore(ctx, cfg.Journal, log)
	if err != nil {
		return err
	}
	s := &broker.Signer{Key: key.Signer(), Kid: key.ID, Ledger: ledgerKeys, Catalog: cfg.Catalog, Journal: journal}
	ln, err := Listen(cfg.Listen)
	if err != nil {
		journal.Close()
		return err
	}
	g := NewGroup(ctx, log)
	g.OnStop(func() { journal.Close() })
	allow := func(r *http.Request) bool {
		if r.TLS == nil {
			return false
		}
		peer, err := identity.PeerID(*r.TLS, cfg.TrustDomain)
		return err == nil && allowed[peer.String()]
	}
	// The library handler has no liveness route; certificate holders get
	// one here, as on every other mutual TLS listener.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.Handle("/", s.Handler(allow))
	g.Serve("entitlements", &http.Server{
		Handler:     AccessLog(log, cfg.TrustDomain, mux),
		TLSConfig:   ServerTLS(leaf, pool, true, "h2", "http/1.1"),
		ReadTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
	}, ln)
	if err := g.ServeHealth(cfg.Health, &Health{Ready: func(ctx context.Context) (bool, map[string]any) {
		_, err := journal.Outbox(ctx, 1)
		return err == nil, map[string]any{"journal": err == nil}
	}}); err != nil {
		return err
	}
	log.Info("stit-license-signer is ready", "identity", id.String(), "key", key.ID, "products", len(cfg.Catalog), "callers", len(allowed), "version", Version)
	return g.Wait()
}
