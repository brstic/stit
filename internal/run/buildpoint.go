package run

import (
	"context"
	"log/slog"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
)

// EnforcementPoint is a policy source kept current by the control plane,
// for enforcement points that live in their own module.
type EnforcementPoint struct {
	ID     identity.ID
	Source enforce.Source
	Events func(audit.Event)
	point  *point
}

// Sync runs the policy sync in g.
func (e *EnforcementPoint) Sync(g *Group) { e.point.sync(g) }

// Ready is the readiness of the enforcement point.
func (e *EnforcementPoint) Ready(ctx context.Context) (bool, map[string]any) {
	return e.point.ready(ctx)
}

// BuildPoint prepares an edge enforcement point with the gateway role.
func BuildPoint(cfg *config.Point, log *slog.Logger) (*EnforcementPoint, error) {
	id := identity.Gateway(cfg.TrustDomain, cfg.Tenant, cfg.Environment, cfg.Name)
	pt, err := newPoint(cfg, id, true, budget.NewMemory(), log)
	if err != nil {
		return nil, err
	}
	return &EnforcementPoint{ID: id, Source: pt.Runner, Events: func(e audit.Event) { pt.Queue.RecordOrCount(e) }, point: pt}, nil
}
