package compile

import (
	"context"
	"fmt"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/policy"
)

// Tested is Source followed by the policy's own tests (PolicyTest): a case
// that does not come out as it says is an error like any other. Whoever
// stores or signs a policy uses it. An enforcement point does not: a policy
// that is signed and in force must not be dropped by a program restart.
func Tested(tenant, environment string, src []byte) (*Result, error) {
	res, err := Source(tenant, environment, src)
	if err != nil {
		return res, err
	}
	res.Issues = append(res.Issues, runTests(res.Set)...)
	if policy.HasErrors(res.Issues) {
		return res, ErrInvalid
	}
	return res, nil
}

// Cases is the number of test cases in the set.
func Cases(set *policy.Set) int {
	n := 0
	for _, t := range set.Tests {
		n += len(t.Spec.Cases)
	}
	return n
}

func runTests(set *policy.Set) []policy.Issue {
	var out []policy.Issue
	for _, t := range set.Tests {
		at := t.Spec.At
		if at == "" {
			at = policy.DefaultTestTime
		}
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			continue // refused by policy.Compile
		}
		e := &decision.Engine{Set: set, Ledger: budget.Unlimited{}, Clock: func() time.Time { return now }}
		for i := range t.Spec.Cases {
			tc := &t.Spec.Cases[i]
			d := ask(e, tc, now)
			got := "deny"
			switch {
			case d.Allow && d.NeedsApproval:
				got = "approval"
			case d.Allow:
				got = "allow"
			}
			if got == tc.Expect && (tc.Reason == "" || tc.Reason == d.Reason) {
				continue
			}
			want := tc.Expect
			if tc.Reason != "" {
				want += " (" + tc.Reason + ")"
			}
			if got == "deny" {
				got += " (" + d.Reason + ")"
			}
			if d.Policy != "" {
				got += " by " + d.Policy
			}
			out = append(out, policy.Issue{Severity: policy.SeverityError, Code: "test_failed", Ref: policy.KindPolicyTest + "/" + t.Metadata.Name,
				Message: fmt.Sprintf("%s: expected %s, the policy says %s", tc.Name, want, got)})
		}
	}
	return out
}

func ask(e *decision.Engine, tc *policy.TestCase, now time.Time) decision.Decision {
	ctx := context.Background()
	own := func(tenant string) string {
		if tenant == "" {
			return e.Set.Tenant
		}
		return tenant
	}
	var id decision.Identity
	if as := tc.As; as != nil {
		id = decision.Identity{
			Verified: true, Tenant: own(as.Tenant), Environment: e.Set.Environment, Subject: as.Subject, Groups: as.Groups, Roles: as.Roles,
			Agent: as.Agent, Workload: as.Workload, Risk: as.Risk, AuthTime: now.Add(-time.Duration(as.SignedInSecondsAgo) * time.Second),
		}
		if as.Device {
			id.Device = decision.Device{ID: "test-device", Verified: true}
		}
	}
	switch {
	case tc.Access != nil:
		return e.EvaluateAccess(decision.AccessRequest{Identity: id, Service: tc.Access.Service, Purpose: tc.Access.Purpose})
	case tc.Operation != nil:
		o := tc.Operation
		attrs := map[string]any{}
		for k, v := range o.Resource.Attrs {
			attrs[k] = v
		}
		return e.EvaluateOperation(decision.OperationRequest{
			Identity: id, Workload: o.Workload, Operation: o.Operation, Amount: o.Amount,
			Resource: decision.Resource{Type: o.Resource.Type, ID: o.Resource.ID, Found: !o.Resource.Missing, Tenant: own(o.Resource.Tenant), Owner: o.Resource.Owner, Attrs: attrs},
		})
	case tc.Route != nil:
		return e.AuthorizeRoute(ctx, decision.RouteRequest{Identity: id, Host: tc.Route.Host, Method: tc.Route.Method, Path: tc.Route.Path}).Decision
	default:
		g := tc.Egress
		return e.AuthorizeEgress(ctx, decision.EgressRequest{Workload: g.Workload, Service: g.Service, Host: g.Host, IP: g.IP, Port: g.Port, Method: g.Method, Path: g.Path}).Decision
	}
}
