package run

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/store"
)

// PaymentKey is the purpose of the payment ledger's signing key.
const PaymentKey = "payment"

// Broker runs one domain of the operation broker until ctx ends.
func Broker(ctx context.Context, cfg *config.Broker, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Domain == config.DomainLedger {
		return ledger(ctx, cfg, log)
	}
	st, err := OpenStore(ctx, cfg.Store, log)
	if err != nil {
		return err
	}
	id := identity.Broker(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name)
	// Budgets and single-use grants are counted in the broker's database,
	// so that replicas share them.
	pt, err := newPoint(&cfg.Point, id, true, st, log)
	if err != nil {
		st.Close()
		return err
	}
	gk, err := pt.Trust.GrantKeys()
	if err != nil {
		st.Close()
		return err
	}
	b := &broker.Broker{
		Audience: cfg.GrantAudience(), Critical: cfg.IsCritical(), Source: pt.Runner, Store: st,
		Trusted: gk, Issuer: pt.Trust.Issuer, Events: pt.Queue, Log: log, CacheTTL: cfg.CacheTTL.D(),
		Peer: func(r *http.Request) (identity.ID, error) {
			if r.TLS == nil {
				return identity.ID{}, errors.New("the broker requires mutual TLS")
			}
			return identity.PeerID(*r.TLS, cfg.TrustDomain)
		},
	}
	g := NewGroup(ctx, log)
	g.OnStop(func() { st.Close() })
	switch cfg.Domain {
	case config.DomainOrders:
		broker.RegisterOrders(b)
		broker.RegisterExports(b, cfg.Exports.TTL.Or(15*time.Minute))
		g.Go("export purge", func(ctx context.Context) error {
			return Every(ctx, time.Minute, log, "export purge", func(ctx context.Context) error {
				n, err := broker.PurgeExports(ctx, b, cfg.Tenant)
				if n > 0 {
					log.Info("expired exports deleted", "count", n)
				}
				return err
			})
		})
		if cfg.Mail != nil {
			if err := startMail(g, b, cfg, log); err != nil {
				st.Close()
				return err
			}
		}
	case config.DomainLicensing:
		ls := &broker.SignerClient{URL: strings.TrimSuffix(cfg.Licensing.Signer.URL, "/"), HTTP: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: ClientTLS(pt.Leaf, pt.Pool, cfg.TrustDomain, identity.RoleSigner, cfg.Licensing.Signer.Name), IdleConnTimeout: 90 * time.Second},
		}}
		broker.RegisterLicensing(b, ls)
		// Issuances that were reserved when the signer could not be reached
		// are finished by asking it for the outcome, never by signing again.
		g.Go("licence reconciliation", func(ctx context.Context) error {
			return Every(ctx, cfg.Licensing.ReconcileInterval.Or(30*time.Second), log, "licence reconciliation", func(ctx context.Context) error {
				finished, pending, err := broker.Reconcile(ctx, b, ls, cfg.Tenant)
				if finished > 0 || pending > 0 {
					log.Info("licence reconciliation", "finished", finished, "pending", pending)
				}
				return err
			})
		})
	}
	g.Go("deferred operations", func(ctx context.Context) error {
		return Every(ctx, 2*time.Second, log, "deferred operations", func(ctx context.Context) error {
			done, dropped, err := broker.RunDeferred(ctx, b, cfg.Tenant)
			if done > 0 || dropped > 0 {
				log.Info("deferred operations", "done", done, "dropped", dropped)
			}
			return err
		})
	})
	ln, err := Listen(cfg.Listen)
	if err != nil {
		st.Close()
		return err
	}
	pt.sync(g)
	SweepLoop(g, st)
	tracer := newTracer("stit-broker", cfg.Tracing, false)
	defer tracer.Close()
	g.Serve("operations", &http.Server{
		Handler:     AccessLog(log, cfg.TrustDomain, tracer.Middleware(b.Handler())),
		TLSConfig:   ServerTLS(pt.Leaf, pt.Pool, true, "h2", "http/1.1"),
		ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
	}, ln)
	if err := g.ServeHealth(cfg.Health, &Health{Ready: pt.ready, Stats: withTraceStats(tracer, b.Stats)}); err != nil {
		return err
	}
	log.Info("stit-broker is ready", "identity", id.String(), "domain", cfg.Domain, "audience", b.Audience, "critical", b.Critical, "operations", b.Operations(), "version", Version)
	return g.Wait()
}

// startMail registers mail.send and delivers what it queues.
func startMail(g *Group, b *broker.Broker, cfg *config.Broker, log *slog.Logger) error {
	m := cfg.Mail
	templates := map[string]broker.Template{}
	for name, t := range m.Templates {
		templates[name] = broker.Template(t)
	}
	if err := broker.RegisterMail(b, templates); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(m.SMTP)
	if m.ServerName != "" {
		host = m.ServerName
	}
	out := &broker.SMTP{Addr: m.SMTP, ServerName: host, Username: m.Username, Password: m.Password, From: m.From, Plaintext: m.Plaintext}
	if m.CA != "" {
		pem, err := os.ReadFile(m.CA)
		if err != nil {
			return fmt.Errorf("mail.ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("mail.ca: no certificate in the file")
		}
		out.TLS = &tls.Config{RootCAs: pool}
	}
	g.Go("mail delivery", func(ctx context.Context) error {
		return Every(ctx, 5*time.Second, log, "mail delivery", func(ctx context.Context) error {
			sent, _, err := broker.DeliverMail(ctx, b, cfg.Tenant, out.Send)
			if sent > 0 {
				log.Info("mail delivered", "count", sent)
			}
			return err
		})
	})
	return nil
}

// ledger runs the payment ledger: it accepts the payment provider's signed
// notifications and records what was paid in a form the licence signer can
// verify without trusting the broker.
func ledger(ctx context.Context, cfg *config.Broker, log *slog.Logger) error {
	key, err := keys.Load(cfg.Ledger.KeyDir, PaymentKey)
	if err != nil {
		return fmt.Errorf("payment key: %w (create it with `stit keys generate --licensing`)", err)
	}
	id := identity.Broker(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name)
	pt, err := newPoint(&cfg.Point, id, false, nil, log)
	if err != nil {
		return err
	}
	st, err := OpenStore(ctx, cfg.Store, log)
	if err != nil {
		return err
	}
	l := &broker.Ledger{Store: st, Key: key.Signer(), Kid: key.ID, ProviderSecret: []byte(cfg.Ledger.ProviderSecret)}
	ln, err := Listen(cfg.Listen)
	if err != nil {
		st.Close()
		return err
	}
	g := NewGroup(ctx, log)
	g.OnStop(func() { st.Close() })
	mux := http.NewServeMux()
	mux.Handle("POST /v1/payments/notifications", l.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	g.Serve("payment-notifications", &http.Server{
		Handler:     AccessLog(log, "", mux),
		TLSConfig:   ServerTLS(pt.Leaf, pt.Pool, false, "h2", "http/1.1"),
		ReadTimeout: 15 * time.Second, IdleTimeout: time.Minute,
	}, ln)
	if err := g.ServeHealth(cfg.Health, &Health{Ready: func(ctx context.Context) (bool, map[string]any) {
		_, err := st.Outbox(ctx, 1)
		return err == nil, map[string]any{"store": err == nil}
	}}); err != nil {
		return err
	}
	log.Info("stit-broker (payment ledger) is ready", "identity", id.String(), "key", key.ID, "version", Version)
	return g.Wait()
}

// MigrateStore applies the database migrations of a store and returns. It
// is what the migrate subcommands run: with a connection that owns the
// schema, from a deployment job, so that the service itself can run with a
// role that cannot change it.
func MigrateStore(ctx context.Context, c config.Store, log *slog.Logger) error {
	if c.Driver != "postgres" {
		return errors.New("migrate: the store driver is not postgres; there is nothing to migrate")
	}
	if c.URL == "" {
		return errors.New("migrate: the database URL is not set")
	}
	c.Migrate = true
	st, err := OpenStore(ctx, c, log)
	if err != nil {
		return err
	}
	return st.Close()
}

// SeedBroker writes the records of the Workshop example into the broker's
// database: a handful of orders, or of purchases. It is for evaluation; a
// record that exists is left alone, so running it again never undoes what
// happened to an order since (broker.SeedOrder itself overwrites, hence the
// lookup first).
func SeedBroker(ctx context.Context, cfg *config.Broker, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	st, err := OpenStore(ctx, cfg.Store, log)
	if err != nil {
		return err
	}
	defer st.Close()
	n := 0
	err = st.Tx(ctx, cfg.Tenant, func(tx store.Tx) error {
		n = 0
		keep := func(err error) error {
			if err == nil {
				n++
			} else if errors.Is(err, store.ErrConflict) {
				return nil
			}
			return err
		}
		if cfg.Domain == config.DomainOrders {
			for _, o := range []broker.Order{
				{OrderID: "o-1001", Owner: "c-77", Status: "paid", Total: 1200000, Currency: "RSD", Day: "2026-12-15", Paid: true, RecipientConfirmed: true, Email: "c77@example.test", Address: "Bulevar 1, Beograd", CardLast4: "4242", InternalNote: "VIP, do not upsell", Margin: 310000},
				{OrderID: "o-1002", Owner: "c-77", Status: "shipped", Total: 450000, Currency: "RSD", Day: "2026-12-16", Paid: true, RecipientConfirmed: true, Email: "c77@example.test", Address: "Bulevar 1, Beograd", CardLast4: "4242", Margin: 90000},
				{OrderID: "o-2001", Owner: "c-88", Status: "paid", Total: 990000, Currency: "RSD", Day: "2026-12-16", Paid: true, RecipientConfirmed: true, Email: "c88@example.test", Address: "Kej 8, Novi Sad", CardLast4: "1881", InternalNote: "chargeback history", Margin: 250000},
				{OrderID: "o-2002", Owner: "c-88", Status: "new", Total: 150000, Currency: "RSD", Day: "2026-12-17", Paid: false, Email: "c88@example.test", Address: "Kej 8, Novi Sad", CardLast4: "1881", Margin: 30000},
			} {
				var have map[string]any
				if _, err := tx.GetDoc(broker.KindOrder, o.OrderID, &have); err == nil {
					continue
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
				if err := keep(broker.SeedOrder(tx, o)); err != nil {
					return err
				}
			}
			return nil
		}
		for _, p := range []broker.Purchase{
			{PurchaseID: "p-501", Owner: "c-77", Product: "motoflasher-pro", Amount: 2400000, Currency: "RSD"},
			{PurchaseID: "p-502", Owner: "c-77", Product: "motoflasher-basic", Amount: 900000, Currency: "RSD"},
			{PurchaseID: "p-601", Owner: "c-88", Product: "motoflasher-pro", Amount: 2400000, Currency: "RSD"},
		} {
			if err := keep(broker.SeedPurchase(tx, p)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	log.Info("example records written", "domain", cfg.Domain, "tenant", cfg.Tenant, "records", n)
	return nil
}
