package simulate

import (
	"context"
	"time"

	"github.com/brstic/stit/internal/budget"
)

// unlimited is a ledger that never refuses and never records: a simulation
// must not consume anybody's budget, and it compares rules, not load.
type unlimited struct{}

func (unlimited) Reserve(context.Context, time.Time, []budget.Reservation) (budget.Result, error) {
	return budget.Result{OK: true}, nil
}

func (unlimited) Usage(context.Context, time.Time, string, time.Duration) (int64, error) {
	return 0, nil
}
