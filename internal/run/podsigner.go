package run

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/podcert"
)

// PodSigner runs the certificate signer of a Kubernetes cluster until ctx
// ends.
func PodSigner(ctx context.Context, cfg *config.PodSigner, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	certPEM, err := os.ReadFile(cfg.WorkloadCA.Cert)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(cfg.WorkloadCA.Key)
	if err != nil {
		return err
	}
	ca, err := identity.LoadCA(cfg.TrustDomain, certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("workloadCA: %w", err)
	}
	if !ca.OnlyWorkloads(cfg.Tenant, cfg.Environment) {
		return errors.New("workloadCA: not a CA for the workloads of this organisation and environment alone (stit ca init --workloads)")
	}
	pt, err := newPoint(&cfg.Point, identity.Gateway(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name), true, budget.NewMemory(), log)
	if err != nil {
		return err
	}
	k := cfg.Kubernetes
	if k.URL == "" {
		const dir = "/var/run/secrets/kubernetes.io/serviceaccount/"
		k.URL, k.CA, k.TokenFile = "https://kubernetes.default.svc", dir+"ca.crt", dir+"token"
	}
	api, err := podcert.NewAPI(k.URL, k.CA, k.TokenFile)
	if err != nil {
		return fmt.Errorf("kubernetes: %w", err)
	}
	lifetime := cfg.Lifetime.D()
	if lifetime == 0 {
		lifetime = 2 * time.Hour
	}
	s := &podcert.Signer{
		API: api, CA: ca, Source: pt.Runner, Events: func(e audit.Event) { pt.Queue.RecordOrCount(e) }, Log: log,
		TrustDomain: cfg.TrustDomain, Tenant: cfg.Tenant, Environment: cfg.Environment, Lifetime: lifetime,
	}
	g := NewGroup(ctx, log)
	pt.sync(g)
	for _, ns := range cfg.Namespaces {
		g.Go("requests of "+ns, func(ctx context.Context) error {
			s.Serve(ctx, ns)
			return nil
		})
	}
	if err := g.ServeHealth(cfg.Health, &Health{Ready: pt.ready, Stats: s.Counts}); err != nil {
		return err
	}
	log.Info("stit-podsigner is ready", "identity", pt.ID.String(), "signer", podcert.SignerName, "namespaces", cfg.Namespaces, "version", Version)
	return g.Wait()
}
