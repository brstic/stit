//go:build unix

package decision

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/policy"
)

func cpuTime() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// BenchmarkDecisionCost reports the processor time a million decisions of
// each kind take, garbage collection included, with 5,000 more access rules
// than the example has. Budgets are counted in memory and signing, transport
// and the trail are not part of it.
//
//	go test -run '^$' -bench DecisionCost ./internal/decision
func BenchmarkDecisionCost(b *testing.B) {
	var src bytes.Buffer
	src.Write(examples.Workshop("target"))
	for i := range 5000 {
		fmt.Fprintf(&src, "\n---\napiVersion: stit/v1\nkind: AccessPolicy\nmetadata: {tenant: workshop, environment: production, name: generated-%05d}\nspec:\n  service: orders-broker\n  principals: [\"group:team-%05d\"]\n  purposes: [incident]\n  requireDevice: true\n  maxSessionSeconds: 600\n  onDependencyFailure: deny\n", i, i)
	}
	d, issues := policy.Parse(src.Bytes())
	if policy.HasErrors(issues) {
		b.Fatal(issues)
	}
	set, issues := policy.Compile("workshop", "production", d)
	if policy.HasErrors(issues) {
		b.Fatal(issues)
	}
	ctx := context.Background()
	for _, c := range []struct {
		name string
		do   func(e *Engine) bool
	}{
		{"operation", func(e *Engine) bool {
			return e.EvaluateOperation(readOrder(customer("c-77"), order("o-1", "workshop", "c-77"))).Allow
		}},
		{"access", func(e *Engine) bool {
			return e.EvaluateAccess(AccessRequest{Identity: dba(), Service: "orders-db", Purpose: "maintenance"}).Allow
		}},
		// The service that has the 5,000 rules; none of them is for this person.
		{"access-5000-rules-refused", func(e *Engine) bool {
			return !e.EvaluateAccess(AccessRequest{Identity: dba(), Service: "orders-broker", Purpose: "incident"}).Allow
		}},
		{"route", func(e *Engine) bool {
			return e.AuthorizeRoute(ctx, RouteRequest{Host: "shop.workshop.example", Method: "GET", Path: "/products/MF-PRO", Client: "203.0.113.9"}).Allow
		}},
		{"egress", func(e *Engine) bool {
			return e.AuthorizeEgress(ctx, EgressRequest{Workload: "shop-web", Service: "orders-broker"}).Allow
		}},
	} {
		b.Run(c.name, func(b *testing.B) {
			e := &Engine{Set: set, Revision: 42, NotAfter: t0.Add(15 * time.Minute), Ledger: budget.NewMemory(), Clock: func() time.Time { return t0 }}
			for _, rp := range e.Set.Routes {
				rp.Spec.Budgets.ClientPerMinute, rp.Spec.Budgets.ServicePerMinute = 1<<40, 1<<40
			}
			if !c.do(e) {
				b.Fatal("not the decision that is measured")
			}
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			before := cpuTime()
			for range b.N {
				c.do(e)
			}
			b.ReportMetric((cpuTime()-before).Seconds()/float64(b.N)*1e6, "cpu-s/1M")
		})
	}
}
