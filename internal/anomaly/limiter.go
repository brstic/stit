package anomaly

import (
	"context"
	"strings"
	"time"

	"github.com/brstic/stit/internal/budget"
)

// Limiter applies restrictions to the budget ledger behind it: a reservation
// for a per-identity or per-process budget of a restricted key is made
// against the reduced limit. Shared budgets (the service, the organisation)
// and amounts of money are left alone; they are ceilings for everyone and a
// reaction to one key must not move them.
type Limiter struct {
	budget.Ledger
	// Lookup returns the restriction of a key, if one is in force.
	Lookup func(now time.Time, tenant string, scope Scope, key string) (Restriction, bool)
}

// subject extracts tenant, process and identity from a budget key of the
// decision engine:
//
//	op/p/<tenant>/<workload>/<subject>   operations, per principal
//	acc/p/<tenant>/<service>/<subject>   sessions, per principal
//	rt/c/<tenant>/<routes>/<client>      public routes, per client
func subject(key string) (tenant, process, identity string, ok bool) {
	parts := strings.SplitN(key, "/", 5)
	if len(parts) != 5 {
		return "", "", "", false
	}
	switch parts[0] + "/" + parts[1] {
	case "op/p":
		return parts[2], parts[3], parts[4], true
	case "acc/p":
		return parts[2], "", parts[4], true
	case "rt/c":
		return parts[2], "", parts[4], true
	}
	return "", "", "", false
}

// Reserve implements budget.Ledger.
func (l Limiter) Reserve(ctx context.Context, now time.Time, rs []budget.Reservation) (budget.Result, error) {
	if l.Lookup == nil {
		return l.Ledger.Reserve(ctx, now, rs)
	}
	var out []budget.Reservation
	for i, r := range rs {
		tenant, process, id, ok := subject(r.Key)
		if !ok {
			continue
		}
		limit := r.Limit
		if res, found := l.Lookup(now, tenant, Identity, id); found {
			limit = res.Apply(limit)
		}
		if process != "" {
			if res, found := l.Lookup(now, tenant, Process, process); found {
				if v := res.Apply(r.Limit); v < limit {
					limit = v
				}
			}
		}
		if limit != r.Limit {
			if out == nil {
				out = append([]budget.Reservation(nil), rs...)
			}
			out[i].Limit = limit
		}
	}
	if out == nil {
		out = rs
	}
	return l.Ledger.Reserve(ctx, now, out)
}
