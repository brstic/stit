// Package simulate replays recorded decisions against a candidate policy and
// compares the outcome with the active one, before anything is released.
//
// A simulation reports what would change (new allows, new denials), which
// resources are affected, and - just as important - what it could not see:
// rules of the candidate that no recorded request exercised. A monthly
// billing run that never happened during the observation period is a blind
// spot, not a pass.
package simulate

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/policy"
)

// Sample is one recorded request. Exactly one of the request fields is set.
type Sample struct {
	At        time.Time                  `json:"at"`
	Operation *decision.OperationRequest `json:"operation,omitempty"`
	Access    *decision.AccessRequest    `json:"access,omitempty"`
	Route     *decision.RouteRequest     `json:"route,omitempty"`
	Egress    *decision.EgressRequest    `json:"egress,omitempty"`
}

// Change is one request whose outcome differs.
type Change struct {
	Kind     string `json:"kind"`
	Subject  string `json:"subject"`
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Count    int    `json:"count"`
}

// Report is the result of a simulation.
type Report struct {
	Samples   int       `json:"samples"`
	From      time.Time `json:"from,omitempty"`
	To        time.Time `json:"to,omitempty"`
	Unchanged int       `json:"unchanged"`
	// NewAllows and NewDenials count requests whose outcome flips.
	NewAllows  int      `json:"newAllows"`
	NewDenials int      `json:"newDenials"`
	Changes    []Change `json:"changes"`
	// Affected lists services, workloads and operations touched by a change.
	Affected []string `json:"affected"`
	// BlindSpots are rules of the candidate no sample exercised.
	BlindSpots []string `json:"blindSpots"`
	// Rights compares the two policies statically.
	Rights RightsDiff `json:"rights"`
	// BreaksManagement is set when the candidate removes access that is
	// declared necessary to manage and recover the system.
	BreaksManagement []string `json:"breaksManagement"`
	// ExceedsLimits lists rights of the candidate that the organisation
	// has declared nobody else may be given.
	ExceedsLimits []string `json:"exceedsLimits"`
}

// RightsDiff is the static difference between two policy sets.
type RightsDiff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// Invariant is access that must survive every policy change: the path
// operators use to manage and recover the system.
type Invariant struct {
	Service   string `json:"service"`
	Principal string `json:"principal"`
}

func outcome(d decision.Decision) string {
	if d.Allow {
		return "allow"
	}
	return "deny:" + d.Reason
}

// Run compares current and candidate over the samples. Neither engine is
// charged: quota stages run against throwaway ledgers supplied by the caller
// or not at all.
func Run(current, candidate *decision.Engine, samples []Sample, invariants []Invariant) *Report {
	r := &Report{Samples: len(samples), Changes: []Change{}, Affected: []string{}, BlindSpots: []string{}, BreaksManagement: []string{}, ExceedsLimits: []string{}}
	changes := map[string]*Change{}
	affected := map[string]bool{}
	hit := map[string]bool{}
	ctx := context.Background()
	for _, s := range samples {
		if !s.At.IsZero() {
			if r.From.IsZero() || s.At.Before(r.From) {
				r.From = s.At
			}
			if s.At.After(r.To) {
				r.To = s.At
			}
		}
		var before, after decision.Decision
		c := Change{}
		switch {
		case s.Operation != nil:
			before, after = evalOp(current, *s.Operation), evalOp(candidate, *s.Operation)
			c = Change{Kind: "operation", Subject: s.Operation.Identity.Subject, Action: s.Operation.Operation, Resource: s.Operation.Workload + "/" + s.Operation.Resource.Type}
		case s.Access != nil:
			before, after = evalAccess(current, *s.Access), evalAccess(candidate, *s.Access)
			c = Change{Kind: "access", Subject: s.Access.Identity.Subject, Action: "connect", Resource: s.Access.Service}
		case s.Route != nil:
			before, after = evalRoute(ctx, current, *s.Route), evalRoute(ctx, candidate, *s.Route)
			c = Change{Kind: "route", Subject: s.Route.Identity.Subject, Action: s.Route.Method, Resource: s.Route.Host + s.Route.Path}
		case s.Egress != nil:
			before, after = evalEgress(ctx, current, *s.Egress), evalEgress(ctx, candidate, *s.Egress)
			target := s.Egress.Service
			if target == "" {
				target = s.Egress.Host
			}
			c = Change{Kind: "egress", Subject: s.Egress.Workload, Action: "connect", Resource: target}
		default:
			continue
		}
		if after.Allow && after.Policy != "" {
			hit[after.Policy] = true
		}
		b, a := outcome(before), outcome(after)
		if b == a {
			r.Unchanged++
			continue
		}
		switch {
		case after.Allow && !before.Allow:
			r.NewAllows++
		case !after.Allow && before.Allow:
			r.NewDenials++
		default:
			r.Unchanged++ // denied before and after, for a different reason
			continue
		}
		c.Before, c.After = b, a
		key := c.Kind + "|" + c.Action + "|" + c.Resource + "|" + b + "|" + a
		if ex, ok := changes[key]; ok {
			ex.Count++
		} else {
			c.Count = 1
			changes[key] = &c
		}
		affected[c.Resource] = true
	}
	for _, c := range changes {
		r.Changes = append(r.Changes, *c)
	}
	sort.Slice(r.Changes, func(i, j int) bool {
		if r.Changes[i].Count != r.Changes[j].Count {
			return r.Changes[i].Count > r.Changes[j].Count
		}
		return r.Changes[i].Resource+r.Changes[i].Action < r.Changes[j].Resource+r.Changes[j].Action
	})
	for a := range affected {
		r.Affected = append(r.Affected, a)
	}
	sort.Strings(r.Affected)

	// Blind spots: allow rules of the candidate that nothing exercised.
	for _, o := range candidate.Set.Operations {
		if !hit[o.Metadata.Name] {
			r.BlindSpots = append(r.BlindSpots, "OperationPolicy/"+o.Metadata.Name)
		}
	}
	for _, a := range candidate.Set.Access {
		if !hit[a.Metadata.Name] {
			r.BlindSpots = append(r.BlindSpots, "AccessPolicy/"+a.Metadata.Name)
		}
	}
	for _, rp := range candidate.Set.Routes {
		for _, rt := range rp.Spec.Routes {
			if !hit[rp.Metadata.Name+"/"+rt.ID] {
				r.BlindSpots = append(r.BlindSpots, "RoutePolicy/"+rp.Metadata.Name+"/"+rt.ID)
			}
		}
	}
	for _, w := range candidate.Set.WorkloadNames() {
		if e, ok := candidate.Set.Egress[w]; ok && !hit[e.Metadata.Name] {
			r.BlindSpots = append(r.BlindSpots, "EgressPolicy/"+e.Metadata.Name)
		}
	}
	sort.Strings(r.BlindSpots)

	r.Rights = Diff(current.Set, candidate.Set)
	r.BreaksManagement = CheckInvariants(candidate, invariants)
	return r
}

func evalOp(e *decision.Engine, r decision.OperationRequest) decision.Decision {
	if !r.Resource.Found {
		// Recorded at the issuer, which never sees the object: compare the
		// stages the issuer decides.
		return e.PreauthorizeOperation(r)
	}
	return e.EvaluateOperation(r)
}

func evalAccess(e *decision.Engine, r decision.AccessRequest) decision.Decision {
	return e.EvaluateAccess(r)
}

func evalRoute(ctx context.Context, e *decision.Engine, r decision.RouteRequest) decision.Decision {
	cp := *e
	cp.Ledger = budget.Unlimited{}
	return cp.AuthorizeRoute(ctx, r).Decision
}

func evalEgress(ctx context.Context, e *decision.Engine, r decision.EgressRequest) decision.Decision {
	cp := *e
	cp.Ledger = budget.Unlimited{}
	return cp.AuthorizeEgress(ctx, r).Decision
}

// CheckInvariants returns the invariants the candidate policy breaks. The
// check asks the rules, not a recorded sample: the principal must be named by
// an access rule of the service and no mandatory deny may cover it.
func CheckInvariants(candidate *decision.Engine, invariants []Invariant) []string {
	out := []string{}
	for _, inv := range invariants {
		ok := false
		if svc, exists := candidate.Set.Services[inv.Service]; exists && svc.Spec.Exposure == "private" {
			for _, a := range candidate.Set.AccessFor(inv.Service) {
				for _, p := range a.Spec.Principals {
					ok = ok || p == inv.Principal
				}
			}
			if candidate.Set.FirstDeny(policy.DenyQuery{Principals: []string{inv.Principal}, Service: inv.Service, Operation: "connect"}) != nil {
				ok = false
			}
		}
		if !ok {
			out = append(out, fmt.Sprintf("%s can no longer reach %s", inv.Principal, inv.Service))
		}
	}
	return out
}

// Limit says who may be given a service or a business operation at all,
// whatever a policy grants. It is kept outside the policy, so the revision
// that widens a right cannot also remove what forbids it.
type Limit struct {
	Service   string `json:"service,omitempty"`
	Operation string `json:"operation,omitempty"`
	// Only are the principals that may have it; a workload that may open
	// connections to the service is written workload:NAME.
	Only []string `json:"only"`
}

// CheckLimits returns the rights of a policy that go beyond the limits. A
// mandatory deny does not excuse a right: the next revision may drop it.
func CheckLimits(set *policy.Set, limits []Limit) []string {
	found := map[string]bool{}
	for _, l := range limits {
		only := map[string]bool{}
		for _, p := range l.Only {
			only[p] = true
		}
		check := func(who, what string) {
			if !only[who] {
				found[who+" would be given "+what] = true
			}
		}
		if l.Service != "" {
			for _, a := range set.AccessFor(l.Service) {
				for _, p := range a.Spec.Principals {
					check(p, "service "+l.Service)
				}
			}
			for w, e := range set.Egress {
				for _, r := range e.Spec.Allow {
					if r.Service == l.Service {
						check("workload:"+w, "service "+l.Service)
					}
				}
			}
		}
		if l.Operation != "" {
			for _, o := range set.Operations {
				if o.Spec.Operation == l.Operation {
					check(o.Spec.Principal, "operation "+l.Operation)
				}
			}
		}
	}
	out := make([]string, 0, len(found))
	for f := range found {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Diff lists rights present in one set and not in the other.
func Diff(current, candidate *policy.Set) RightsDiff {
	a, b := rights(current), rights(candidate)
	d := RightsDiff{Added: []string{}, Removed: []string{}}
	for k := range b {
		if !a[k] {
			d.Added = append(d.Added, k)
		}
	}
	for k := range a {
		if !b[k] {
			d.Removed = append(d.Removed, k)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	return d
}

// rights flattens a set into comparable statements. Limits are part of the
// statement, so widening a limit shows up as one right removed and a broader
// one added.
func rights(s *policy.Set) map[string]bool {
	out := map[string]bool{}
	if s == nil {
		return out
	}
	for _, a := range s.Access {
		for _, p := range a.Spec.Principals {
			out[fmt.Sprintf("access: %s -> %s (session %ds, device %v)", p, a.Spec.Service, a.Spec.MaxSessionSeconds, a.Spec.RequireDevice)] = true
		}
	}
	for _, o := range s.Operations {
		sp := o.Spec
		out[fmt.Sprintf("operation: %s may %s on %s via %s (rows %d, fields %v, %d/min principal, %d/min tenant, max amount %d)",
			sp.Principal, sp.Operation, sp.Resource, sp.Workload, sp.Result.MaxRows, sp.Result.Fields, sp.Budgets.PrincipalPerMinute, sp.Budgets.TenantPerMinute, sp.Limits.MaxAmount)] = true
	}
	for _, rp := range s.Routes {
		for _, rt := range rp.Spec.Routes {
			for _, m := range rt.Methods {
				for _, h := range rp.Spec.Hosts {
					out[fmt.Sprintf("route: %s %s%s (%s)", m, h, rt.Path, rt.Auth)] = true
				}
			}
		}
	}
	for w, e := range s.Egress {
		for _, r := range e.Spec.Allow {
			target := "service " + r.Service
			if r.Host != "" {
				target = fmt.Sprintf("host %s ports %v paths %v", r.Host, r.Ports, r.Paths)
			}
			out[fmt.Sprintf("egress: %s -> %s", w, target)] = true
		}
	}
	for name, w := range s.Workloads {
		for _, h := range w.Spec.Holds {
			if h.Via == "direct" {
				out[fmt.Sprintf("holds: %s directly holds %s %v (%s)", name, h.Resource, h.Access, h.Scope)] = true
			}
		}
	}
	return out
}
