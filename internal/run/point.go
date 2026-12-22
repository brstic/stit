package run

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
)

// point is what the Go enforcement points share: the certificate, the pinned
// trust material, the local audit queue and the runner that keeps the
// verified policy current.
type point struct {
	ID     identity.ID
	Leaf   *Keypair
	Pool   *x509.CertPool
	Trust  *keys.Trust
	Queue  *audit.Queue
	Runner *enforce.Runner
}

func decodeQueueKey(v string) ([]byte, error) {
	v = strings.TrimSpace(v)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("STIT_QUEUE_KEY must be 32 bytes in base64")
}

// newPoint loads the identity and trust of an enforcement point. With sync
// set it also prepares the runner; ledger backs the budgets of the engine.
func newPoint(cfg *config.Point, id identity.ID, sync bool, ledger budget.Ledger, log *slog.Logger) (*point, error) {
	pool, err := LoadPool(cfg.Identity.CA)
	if err != nil {
		return nil, err
	}
	leaf, err := LoadKeypair(cfg.Identity)
	if err != nil {
		return nil, err
	}
	leaf.Log = log
	if err := leaf.Expect(id); err != nil {
		return nil, err
	}
	p := &point{ID: id, Leaf: leaf, Pool: pool}
	if !sync {
		return p, nil
	}
	if p.Trust, err = keys.LoadTrust(cfg.Trust); err != nil {
		return nil, err
	}
	if p.Trust.TrustDomain != cfg.TrustDomain {
		return nil, fmt.Errorf("the trust file belongs to trust domain %s, the configuration says %s", p.Trust.TrustDomain, cfg.TrustDomain)
	}
	if _, err := p.Trust.BundleRoot(); err != nil {
		return nil, err
	}
	capacity := cfg.Queue.Capacity
	if capacity <= 0 {
		capacity = 10000
	}
	if cfg.Queue.Persist {
		key, err := decodeQueueKey(cfg.Queue.Key)
		if err != nil {
			return nil, err
		}
		p.Queue, err = audit.NewQueue(capacity, filepath.Join(cfg.StateDir, "queue"), key)
		if err != nil {
			return nil, err
		}
	} else if p.Queue, err = audit.NewQueue(capacity, "", nil); err != nil {
		return nil, err
	}
	wait := cfg.SyncWaitSeconds
	if wait == 0 {
		wait = 20
	}
	transport := enforce.HTTPTransport(strings.TrimSuffix(cfg.Control.URL, "/"), ClientTLS(leaf, pool, cfg.TrustDomain, identity.RoleControl, ""))
	p.Runner = &enforce.Runner{
		ID: id, Version: Version, Trust: p.Trust, Ledger: ledger, Queue: p.Queue, Wait: wait,
		// A control plane that accepts the connection and then says nothing
		// must not hold the loop for ever.
		Transport: func(ctx context.Context, req enforce.SyncRequest) (*enforce.SyncResponse, error) {
			ctx, cancel := context.WithTimeout(ctx, time.Duration(wait+15)*time.Second)
			defer cancel()
			return transport(ctx, req)
		},
		OnReject: func(revision int64, err error) {
			log.Error("policy bundle refused", "revision", revision, "error", err.Error())
		},
		OnContact: func(err error) {
			if err != nil {
				log.Warn("no exchange with the control plane", "url", cfg.Control.URL, "error", err.Error())
				return
			}
			log.Info("the control plane answers again", "url", cfg.Control.URL)
		},
		OnActivate: func(a *enforce.Active) {
			log.Info("policy bundle activated", "revision", a.Manifest.Revision, "policy", a.Content.Policy.Number, "notAfter", time.Unix(a.Manifest.NotAfter, 0).UTC().Format(time.RFC3339))
		},
	}
	if cfg.StateDir != "" {
		p.Runner.Dir = &bundle.Dir{Path: filepath.Join(cfg.StateDir, "bundle")}
	}
	return p, nil
}

// ready is the readiness of an enforcement point: it has a verified policy
// that the control plane confirmed in this process lifetime.
func (p *point) ready(context.Context) (bool, map[string]any) {
	st := p.Runner.State()
	active := p.Runner.Current() != nil
	return active, map[string]any{"policy": active, "revision": st.Revision, "lease": p.Runner.LeaseValid(), "confirmed": p.Runner.Confirmed(), "queued": p.Queue.Stats()}
}

// sync runs the runner in the group.
func (p *point) sync(g *Group) {
	g.Go("policy sync", func(ctx context.Context) error {
		p.Runner.Run(ctx)
		return nil
	})
}
