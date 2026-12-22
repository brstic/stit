package decision

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/netguard"
	"github.com/brstic/stit/internal/policy"
)

// Engine evaluates one compiled policy set.
type Engine struct {
	Set      *policy.Set
	Revision int64
	// NotAfter is the expiry of the bundle the set came from. Past it the
	// engine denies everything: an enforcement point that cannot refresh its
	// policy must not keep granting on stale rules.
	NotAfter time.Time
	Ledger   budget.Ledger
	Clock    func() time.Time
}

func (e *Engine) now() time.Time {
	if e.Clock != nil {
		return e.Clock()
	}
	return time.Now()
}

type eval struct {
	d     Decision
	start time.Time
}

func (e *Engine) begin() *eval {
	return &eval{d: Decision{Revision: e.Revision}, start: time.Now()}
}

func (ev *eval) pass(stage, detail string) {
	ev.d.Trace = append(ev.d.Trace, Step{Stage: stage, Outcome: Pass, Detail: detail})
}

func (ev *eval) deny(stage, reason, detail string) Decision {
	ev.d.Trace = append(ev.d.Trace, Step{Stage: stage, Outcome: Deny, Detail: detail})
	ev.d.Allow, ev.d.Reason, ev.d.Stage = false, reason, stage
	ev.d.Grant, ev.d.Reservations = nil, nil
	ev.d.Elapsed = time.Since(ev.start)
	return ev.d
}

func (ev *eval) allow() Decision {
	ev.d.Allow, ev.d.Reason, ev.d.Stage = true, ReasonOK, StageQuota
	ev.d.Elapsed = time.Since(ev.start)
	return ev.d
}

// identity and environment stages shared by all request kinds.
func (e *Engine) identity(ev *eval, id Identity) (Decision, bool) {
	if !id.Verified || id.Subject == "" {
		return ev.deny(StageIdentity, ReasonUnverified, "no verified identity"), false
	}
	if id.Tenant != e.Set.Tenant {
		return ev.deny(StageIdentity, ReasonTenant, "identity belongs to another organisation"), false
	}
	ev.pass(StageIdentity, id.Subject)
	return Decision{}, true
}

func (e *Engine) environment(ev *eval, id Identity) (Decision, bool) {
	if id.Environment != "" && id.Environment != e.Set.Environment {
		return ev.deny(StageEnvironment, ReasonEnvironment, fmt.Sprintf("identity is for %s, policy is for %s", id.Environment, e.Set.Environment)), false
	}
	if !e.NotAfter.IsZero() && !e.now().Before(e.NotAfter) {
		return ev.deny(StageEnvironment, ReasonPolicyExpired, "the active policy revision has expired"), false
	}
	ev.pass(StageEnvironment, e.Set.Environment)
	return Decision{}, true
}

// quota is the final stage: an all-or-nothing reservation.
func (e *Engine) quota(ctx context.Context, ev *eval, rs []budget.Reservation, dryRun bool) (Decision, bool) {
	ev.d.Reservations = rs
	if dryRun {
		ev.pass(StageQuota, "not charged (evaluation only)")
		return Decision{}, true
	}
	if len(rs) == 0 {
		ev.pass(StageQuota, "no budget applies")
		return Decision{}, true
	}
	if e.Ledger == nil {
		return ev.deny(StageQuota, ReasonDependency, "no budget ledger configured"), false
	}
	res, err := e.Ledger.Reserve(ctx, e.now(), rs)
	if err != nil {
		return ev.deny(StageQuota, ReasonDependency, "budget ledger unavailable"), false
	}
	if !res.OK {
		d := ev.deny(StageQuota, ReasonBudget, "budget "+res.Exceeded+" exhausted")
		d.RetryAfter = res.RetryAfter
		return d, false
	}
	ev.pass(StageQuota, fmt.Sprintf("%d budgets charged", len(rs)))
	return Decision{}, true
}

// AuthorizeOperation decides and charges the budgets.
func (e *Engine) AuthorizeOperation(ctx context.Context, r OperationRequest) Decision {
	return e.operation(ctx, r, modeFull)
}

// EvaluateOperation decides without charging anything. Simulations and the
// exposure view use it.
func (e *Engine) EvaluateOperation(r OperationRequest) Decision {
	return e.operation(context.Background(), r, modeDry)
}

// PreauthorizeOperation runs the stages an issuer can decide without the
// object: identity, prohibitions, environment and the rule for this caller.
// An allow carries the grant template; the object and quota stages are the
// broker's, which holds the authoritative record (CompleteOperation).
func (e *Engine) PreauthorizeOperation(r OperationRequest) Decision {
	return e.operation(context.Background(), r, modePre)
}

// CompleteOperation is the broker's half: the caller presented a grant that
// names the rule the issuer matched. The broker re-checks prohibitions
// against its own policy, verifies that the named rule exists and describes
// exactly this operation, then decides on the authoritative object and
// charges the budgets.
func (e *Engine) CompleteOperation(ctx context.Context, policyName string, r OperationRequest) Decision {
	ev := e.begin()
	id := r.Identity
	if d, ok := e.identity(ev, id); !ok {
		return d
	}
	var pol *policy.OperationPolicy
	for _, o := range e.Set.Operations {
		if o.Metadata.Name == policyName {
			pol = o
			break
		}
	}
	principals := id.Principals()
	if pol != nil {
		principals = append(principals, pol.Spec.Principal)
	}
	if deny := e.Set.FirstDeny(policy.DenyQuery{Principals: principals, Workload: r.Workload, Operation: r.Operation, Resource: r.Resource.Type}); deny != nil {
		ev.d.Policy = deny.Metadata.Name
		return ev.deny(StageMandatory, ReasonMandatoryDeny, deny.Spec.Reason)
	}
	ev.pass(StageMandatory, "no prohibition applies")
	if d, ok := e.environment(ev, id); !ok {
		return d
	}
	if pol == nil || pol.Spec.Workload != r.Workload || pol.Spec.Operation != r.Operation || pol.Spec.Resource != r.Resource.Type {
		return ev.deny(StageService, ReasonNoPolicy, "the grant names a rule this policy revision does not have for this operation")
	}
	ev.d.Policy = pol.Metadata.Name
	ev.d.Binding = pol.Spec.Binding
	ev.pass(StageService, pol.Metadata.Name)
	return e.objectAndQuota(ctx, ev, pol, r, false)
}

const (
	modeFull = iota
	modeDry
	modePre
)

func (e *Engine) operation(ctx context.Context, r OperationRequest, mode int) Decision {
	ev := e.begin()
	id := r.Identity
	if d, ok := e.identity(ev, id); !ok {
		return d
	}
	principals := id.Principals()
	if deny := e.Set.FirstDeny(policy.DenyQuery{Principals: principals, Workload: r.Workload, Operation: r.Operation, Resource: r.Resource.Type}); deny != nil {
		ev.d.Policy = deny.Metadata.Name
		return ev.deny(StageMandatory, ReasonMandatoryDeny, deny.Spec.Reason)
	}
	ev.pass(StageMandatory, "no prohibition applies")
	if d, ok := e.environment(ev, id); !ok {
		return d
	}

	// Service stage: a rule for this workload, operation and resource type
	// that names a principal the caller satisfies.
	if _, ok := e.Set.Workloads[r.Workload]; !ok {
		return ev.deny(StageService, ReasonCaller, "workload "+r.Workload+" is not declared")
	}
	var pol *policy.OperationPolicy
	for _, o := range e.Set.Operations {
		if o.Spec.Workload == r.Workload && o.Spec.Operation == r.Operation && o.Spec.Resource == r.Resource.Type && slices.Contains(principals, o.Spec.Principal) {
			pol = o
			break
		}
	}
	if pol == nil {
		return ev.deny(StageService, ReasonNoPolicy, fmt.Sprintf("no rule lets this principal perform %s on %s through %s", r.Operation, r.Resource.Type, r.Workload))
	}
	ev.d.Policy = pol.Metadata.Name
	ev.d.Binding = pol.Spec.Binding
	ev.pass(StageService, pol.Metadata.Name)
	if mode == modePre {
		ev.d.Grant = grantTemplate(pol)
		d := ev.allow()
		d.Stage = StageService
		return d
	}
	return e.objectAndQuota(ctx, ev, pol, r, mode == modeDry)
}

func grantTemplate(pol *policy.OperationPolicy) *GrantTemplate {
	g := &GrantTemplate{
		Audience: pol.Spec.Grant.Audience,
		TTL:      time.Duration(pol.Spec.Grant.TTLSeconds) * time.Second,
		MaxUses:  pol.Spec.Grant.MaxUses,
	}
	if res := pol.Spec.Result; res.MaxRows > 0 || len(res.Fields) > 0 || res.MaxBytes > 0 {
		g.Limits = &grant.Limits{MaxRows: res.MaxRows, Fields: append([]string(nil), res.Fields...), MaxBytes: res.MaxBytes}
	}
	return g
}

// objectAndQuota runs the last two stages for a chosen rule.
func (e *Engine) objectAndQuota(ctx context.Context, ev *eval, pol *policy.OperationPolicy, r OperationRequest, dryRun bool) Decision {
	id := r.Identity
	// Object stage. Not found, another tenant's object and somebody else's
	// object all produce the same external reason, so the caller cannot
	// probe for the existence of objects it has no right to see.
	for _, ch := range pol.Spec.Checks {
		switch ch {
		case policy.CheckTenant:
			if !r.Resource.Found || r.Resource.Tenant != id.Tenant {
				return ev.deny(StageObject, ReasonObject, ch)
			}
		case policy.CheckOwner:
			if !r.Resource.Found || r.Resource.Owner == "" || r.Resource.Owner != id.Subject {
				return ev.deny(StageObject, ReasonObject, ch)
			}
		case policy.CheckPaid:
			if !r.Resource.Bool("paid") {
				return ev.deny(StageObject, ReasonCondition, ch)
			}
		case policy.CheckNotRefunded:
			if r.Resource.Bool("refunded") {
				return ev.deny(StageObject, ReasonCondition, ch)
			}
		case policy.CheckNotFulfilled:
			if r.Resource.Bool("fulfilled") {
				return ev.deny(StageObject, ReasonCondition, ch)
			}
		case policy.CheckRecipient:
			if !r.Resource.Bool("recipient_confirmed") {
				return ev.deny(StageObject, ReasonCondition, ch)
			}
		case policy.CheckAmount:
			if r.Amount <= 0 || r.Amount > pol.Spec.Limits.MaxAmount {
				return ev.deny(StageObject, ReasonAmount, ch)
			}
		case policy.CheckWorkloadMatch:
			if id.Workload != r.Workload {
				return ev.deny(StageObject, ReasonCaller, ch)
			}
		default:
			// The compiler rejects unknown checks; reaching this means the
			// engine and the policy disagree, which must never allow.
			return ev.deny(StageObject, ReasonCondition, "unknown check "+ch)
		}
	}
	ev.pass(StageObject, strings.Join(pol.Spec.Checks, ", "))
	if a := pol.Spec.Limits.ApprovalAbove; a > 0 && r.Amount > a {
		ev.d.NeedsApproval = true
	}

	cost := int64(pol.Spec.Budgets.Cost)
	if cost < 1 {
		cost = 1
	}
	b := pol.Spec.Budgets
	rs := []budget.Reservation{
		{Key: "op/p/" + id.Tenant + "/" + r.Workload + "/" + id.Subject, Limit: int64(b.PrincipalPerMinute), Cost: cost, Window: time.Minute},
		{Key: "op/t/" + id.Tenant + "/" + r.Workload, Limit: int64(b.TenantPerMinute), Cost: cost, Window: time.Minute},
	}
	if b.ServicePerMinute > 0 {
		rs = append(rs, budget.Reservation{Key: "op/s/" + id.Tenant + "/" + pol.Spec.Grant.Audience + "/" + r.Operation, Limit: int64(b.ServicePerMinute), Cost: cost, Window: time.Minute})
	}
	if day := pol.Spec.Limits.TenantAmountPerDay; day > 0 && r.Amount > 0 {
		rs = append(rs, budget.Reservation{Key: "amt/" + id.Tenant + "/" + r.Operation, Limit: day, Cost: r.Amount, Window: 24 * time.Hour})
	}
	if d, ok := e.quota(ctx, ev, rs, dryRun); !ok {
		return d
	}
	ev.d.Grant = grantTemplate(pol)
	return ev.allow()
}

// AuthorizeAccess decides whether a session to a private service may start.
func (e *Engine) AuthorizeAccess(ctx context.Context, r AccessRequest) Decision {
	return e.access(ctx, r, false)
}

// EvaluateAccess is AuthorizeAccess without charging budgets.
func (e *Engine) EvaluateAccess(r AccessRequest) Decision {
	return e.access(context.Background(), r, true)
}

var riskRank = map[string]int{"low": 1, "medium": 2, "high": 3}

func (e *Engine) access(ctx context.Context, r AccessRequest, dryRun bool) Decision {
	ev := e.begin()
	id := r.Identity
	if d, ok := e.identity(ev, id); !ok {
		return d
	}
	// Built once: the rules below may be thousands.
	principals := id.Principals()
	if deny := e.Set.FirstDeny(policy.DenyQuery{Principals: principals, Service: r.Service, Operation: "connect"}); deny != nil {
		ev.d.Policy = deny.Metadata.Name
		return ev.deny(StageMandatory, ReasonMandatoryDeny, deny.Spec.Reason)
	}
	ev.pass(StageMandatory, "no prohibition applies")
	if d, ok := e.environment(ev, id); !ok {
		return d
	}
	svc, ok := e.Set.Services[r.Service]
	if !ok || svc.Spec.Exposure != "private" {
		// Unknown and not-for-you look the same from outside.
		return ev.deny(StageService, ReasonNoPolicy, "no rule for this service")
	}
	now := e.now()
	var chosen *policy.AccessPolicy
	// Among the rules naming this principal, remember the failure that got
	// furthest so the operator sees the most specific reason.
	bestReason, bestDetail, matched := ReasonNoPolicy, "no rule names this principal for "+r.Service, false
	for _, a := range e.Set.Access {
		if a.Spec.Service != r.Service || !slices.ContainsFunc(a.Spec.Principals, func(p string) bool { return slices.Contains(principals, p) }) {
			continue
		}
		matched = true
		reason, detail := accessConditions(a, id, r.Purpose, now)
		if reason == "" {
			chosen = a
			break
		}
		bestReason, bestDetail = reason, a.Metadata.Name+": "+detail
	}
	if chosen == nil {
		stage := StageService
		if matched {
			stage = StageObject
			ev.pass(StageService, "rule found")
		}
		return ev.deny(stage, bestReason, bestDetail)
	}
	ev.d.Policy = chosen.Metadata.Name
	ev.pass(StageService, chosen.Metadata.Name)
	ev.pass(StageObject, "device, freshness, risk, purpose and time window satisfied")

	var rs []budget.Reservation
	if n := chosen.Spec.Budgets.SessionsPerPrincipalPerHour; n > 0 {
		rs = append(rs, budget.Reservation{Key: "acc/p/" + id.Tenant + "/" + r.Service + "/" + id.Subject, Limit: int64(n), Cost: 1, Window: time.Hour})
	}
	if n := chosen.Spec.Budgets.SessionsPerServicePerHour; n > 0 {
		rs = append(rs, budget.Reservation{Key: "acc/s/" + id.Tenant + "/" + r.Service, Limit: int64(n), Cost: 1, Window: time.Hour})
	}
	if d, ok := e.quota(ctx, ev, rs, dryRun); !ok {
		return d
	}
	flows := svc.Spec.Limits.MaxFlowsPerSession
	if flows < 1 {
		flows = 8
	}
	ev.d.Grant = &GrantTemplate{
		Audience: "connector:" + svc.Spec.Site,
		TTL:      time.Duration(chosen.Spec.MaxSessionSeconds) * time.Second,
		// Every flow of the session presents the grant once; reconnects after
		// a transport interruption are counted too.
		MaxUses:  flows * 8,
		Critical: svc.Spec.Critical,
	}
	return ev.allow()
}

func accessConditions(a *policy.AccessPolicy, id Identity, purpose string, now time.Time) (reason, detail string) {
	sp := a.Spec
	if sp.RequireDevice && !id.Device.Verified {
		return ReasonDevice, "a verified device is required"
	}
	if sp.RequireFreshAuthSeconds > 0 {
		if id.AuthTime.IsZero() || now.Sub(id.AuthTime) > time.Duration(sp.RequireFreshAuthSeconds)*time.Second {
			return ReasonStaleAuth, fmt.Sprintf("authentication older than %ds", sp.RequireFreshAuthSeconds)
		}
	}
	if sp.MaxRisk != "" {
		// An unknown risk level is treated as the highest.
		rank, known := riskRank[id.Risk]
		if !known {
			rank = 3
		}
		if rank > riskRank[sp.MaxRisk] {
			return ReasonRisk, "session risk above " + sp.MaxRisk
		}
	}
	if len(sp.Purposes) > 0 {
		ok := false
		for _, p := range sp.Purposes {
			ok = ok || p == purpose
		}
		if !ok {
			return ReasonPurpose, "purpose must be one of " + strings.Join(sp.Purposes, ", ")
		}
	}
	if w := sp.Window; w != nil && !inWindow(w, now) {
		return ReasonWindow, fmt.Sprintf("allowed %s-%s %s", w.From, w.To, w.Timezone)
	}
	return "", ""
}

var dayNames = [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func inWindow(w *policy.TimeWindow, now time.Time) bool {
	loc, err := time.LoadLocation(w.Timezone)
	if err != nil {
		return false
	}
	local := now.In(loc)
	if len(w.Days) > 0 {
		today, ok := dayNames[local.Weekday()], false
		for _, d := range w.Days {
			ok = ok || d == today
		}
		if !ok {
			return false
		}
	}
	hm := local.Format("15:04")
	if w.From <= w.To {
		return hm >= w.From && hm < w.To
	}
	return hm >= w.From || hm < w.To // window crossing midnight
}

// AuthorizeRoute matches a normalised public request to a declared route.
func (e *Engine) AuthorizeRoute(ctx context.Context, r RouteRequest) RouteDecision {
	ev := e.begin()
	out := func(d Decision) RouteDecision { return RouteDecision{Decision: d} }
	if !e.NotAfter.IsZero() && !e.now().Before(e.NotAfter) {
		return out(ev.deny(StageEnvironment, ReasonPolicyExpired, "the active policy revision has expired"))
	}
	var rp *policy.RoutePolicy
	for _, p := range e.Set.Routes {
		for _, h := range p.Spec.Hosts {
			if h == r.Host {
				rp = p
			}
		}
	}
	if rp == nil {
		return out(ev.deny(StageService, ReasonRouteUnknown, "host is not served"))
	}
	route, params, methodMismatch := matchRoute(rp, r.Method, r.Path)
	if route == nil {
		if methodMismatch {
			return out(ev.deny(StageService, ReasonMethod, "method is not declared for this path"))
		}
		return out(ev.deny(StageService, ReasonRouteUnknown, "path is not declared"))
	}
	ev.d.Policy = rp.Metadata.Name + "/" + route.ID
	res := RouteDecision{Route: route, Policy: rp, Workload: rp.Spec.Workload, Params: params}
	finish := func(d Decision) RouteDecision { res.Decision = d; return res }

	id := r.Identity
	client := r.Client
	if route.Auth == "authenticated" {
		if !id.Verified || id.Subject == "" {
			return finish(ev.deny(StageIdentity, ReasonAuthRequired, "route requires a verified identity"))
		}
		if id.Tenant != e.Set.Tenant {
			return finish(ev.deny(StageIdentity, ReasonTenant, "identity belongs to another organisation"))
		}
		ev.pass(StageIdentity, id.Subject)
		if deny := e.Set.FirstDeny(policy.DenyQuery{Principals: id.Principals(), Workload: rp.Spec.Workload, Operation: "http." + strings.ToLower(r.Method), Resource: route.ID}); deny != nil {
			return finish(ev.deny(StageMandatory, ReasonMandatoryDeny, deny.Spec.Reason))
		}
		if route.Principal != "" && !id.Has(route.Principal) {
			return finish(ev.deny(StageService, ReasonNoPolicy, "route is reserved for "+route.Principal))
		}
		client = "sub:" + id.Subject
	} else {
		ev.pass(StageIdentity, "anonymous route")
	}
	ev.pass(StageService, route.ID)
	cost := int64(route.Cost)
	if cost < 1 {
		cost = 1
	}
	if client == "" {
		client = "unknown"
	}
	rs := []budget.Reservation{
		{Key: "rt/c/" + e.Set.Tenant + "/" + rp.Metadata.Name + "/" + client, Limit: int64(rp.Spec.Budgets.ClientPerMinute), Cost: cost, Window: time.Minute},
		{Key: "rt/s/" + e.Set.Tenant + "/" + rp.Metadata.Name, Limit: int64(rp.Spec.Budgets.ServicePerMinute), Cost: cost, Window: time.Minute},
	}
	if d, ok := e.quota(ctx, ev, rs, false); !ok {
		return finish(d)
	}
	return finish(ev.allow())
}

// matchRoute prefers an exact match, then a template, then the longest
// prefix. methodMismatch reports a path that exists with other methods.
func matchRoute(rp *policy.RoutePolicy, method, path string) (*policy.Route, map[string]string, bool) {
	type cand struct {
		r      *policy.Route
		params map[string]string
		rank   int
	}
	var best *cand
	methodMismatch := false
	for i := range rp.Spec.Routes {
		rt := &rp.Spec.Routes[i]
		var params map[string]string
		rank := 0
		switch rt.Match {
		case "", "exact":
			if rt.Path != path {
				continue
			}
			rank = 1 << 20
		case "template":
			p, ok := matchTemplate(rt.Path, path)
			if !ok {
				continue
			}
			params, rank = p, 1<<19
		case "prefix":
			if path != rt.Path && !strings.HasPrefix(path, strings.TrimSuffix(rt.Path, "/")+"/") {
				continue
			}
			rank = len(rt.Path)
		default:
			continue
		}
		hasMethod := false
		for _, m := range rt.Methods {
			hasMethod = hasMethod || m == method
		}
		if !hasMethod {
			methodMismatch = true
			continue
		}
		if best == nil || rank > best.rank {
			best = &cand{rt, params, rank}
		}
	}
	if best == nil {
		return nil, nil, methodMismatch
	}
	return best.r, best.params, false
}

func matchTemplate(tmpl, path string) (map[string]string, bool) {
	ts, ps := strings.Split(tmpl, "/"), strings.Split(path, "/")
	if len(ts) != len(ps) {
		return nil, false
	}
	params := map[string]string{}
	for i := range ts {
		if strings.HasPrefix(ts[i], "{") && strings.HasSuffix(ts[i], "}") {
			if ps[i] == "" {
				return nil, false
			}
			params[ts[i][1:len(ts[i])-1]] = ps[i]
			continue
		}
		if ts[i] != ps[i] {
			return nil, false
		}
	}
	return params, true
}

// AuthorizeEgress decides one new outbound connection of a workload. The
// starting state is refusal; an inbound connection and its response never
// give the application a right to open new outbound connections.
func (e *Engine) AuthorizeEgress(ctx context.Context, r EgressRequest) EgressDecision {
	ev := e.begin()
	out := func(d Decision) EgressDecision { return EgressDecision{Decision: d} }
	if !e.NotAfter.IsZero() && !e.now().Before(e.NotAfter) {
		return out(ev.deny(StageEnvironment, ReasonPolicyExpired, "the active policy revision has expired"))
	}
	if _, ok := e.Set.Workloads[r.Workload]; !ok {
		return out(ev.deny(StageIdentity, ReasonCaller, "workload is not declared"))
	}
	ev.pass(StageIdentity, r.Workload)
	if deny := e.Set.FirstDeny(policy.DenyQuery{Principals: []string{"workload:" + r.Workload}, Workload: r.Workload, Service: r.Service, Operation: "egress", Resource: r.Host}); deny != nil {
		ev.d.Policy = deny.Metadata.Name
		return out(ev.deny(StageMandatory, ReasonMandatoryDeny, deny.Spec.Reason))
	}
	pol, ok := e.Set.Egress[r.Workload]
	if !ok {
		return out(ev.deny(StageService, ReasonEgress, "workload has no egress policy"))
	}
	ev.d.Policy = pol.Metadata.Name

	var ip netip.Addr
	if r.IP != "" {
		parsed, err := netip.ParseAddr(r.IP)
		if err != nil {
			return out(ev.deny(StageObject, ReasonEgress, "unparseable destination address"))
		}
		ip = parsed
	}
	host := strings.ToLower(strings.TrimSuffix(r.Host, "."))
	for i := range pol.Spec.Allow {
		rule := &pol.Spec.Allow[i]
		if rule.Service != "" {
			if r.Service != rule.Service {
				continue
			}
			svc := e.Set.Services[rule.Service]
			if svc == nil {
				continue
			}
			ev.pass(StageService, "service "+rule.Service)
			res := EgressDecision{Destination: svc.Spec.Destination}
			if d, ok := e.egressQuota(ctx, ev, r, rule, "svc:"+rule.Service); !ok {
				res.Decision = d
				return res
			}
			res.Decision = ev.allow()
			return res
		}
		if r.Service != "" || host == "" || !hostMatches(rule.Host, host) {
			continue
		}
		portOK := false
		for _, p := range rule.Ports {
			portOK = portOK || p == r.Port
		}
		if !portOK {
			continue
		}
		// The name matched; now the address it resolved to must be
		// acceptable. A public name pointing at an internal or link-local
		// address is the classic way around a name based allow list.
		if !ip.IsValid() {
			return out(ev.deny(StageObject, ReasonEgress, "final destination address is required"))
		}
		if netguard.Protected(ip) {
			return out(ev.deny(StageObject, ReasonEgressProtected, fmt.Sprintf("%s resolves to a %s address", host, netguard.Classify(ip))))
		}
		if netguard.Internal(ip) {
			return out(ev.deny(StageObject, ReasonEgressProtected, host+" resolves to an internal address; internal destinations must be registered services"))
		}
		res := EgressDecision{}
		if len(rule.Methods) > 0 || len(rule.Paths) > 0 {
			if r.Method == "" && r.Path == "" {
				res.NetworkOnly = true
			} else {
				if len(rule.Methods) > 0 && !contains(rule.Methods, r.Method) {
					continue
				}
				if len(rule.Paths) > 0 && !pathAllowed(rule.Paths, r.Path) {
					continue
				}
			}
		}
		ev.pass(StageService, "host "+rule.Host)
		ev.pass(StageObject, "final address "+ip.String()+" is "+string(netguard.Classify(ip)))
		if d, ok := e.egressQuota(ctx, ev, r, rule, "host:"+rule.Host); !ok {
			res.Decision = d
			return res
		}
		res.Decision = ev.allow()
		return res
	}
	return out(ev.deny(StageService, ReasonEgress, "no rule allows this destination"))
}

func (e *Engine) egressQuota(ctx context.Context, ev *eval, r EgressRequest, rule *policy.EgressRule, target string) (Decision, bool) {
	var rs []budget.Reservation
	if rule.PerMinute > 0 {
		rs = append(rs, budget.Reservation{Key: "eg/" + e.Set.Tenant + "/" + r.Workload + "/" + target, Limit: int64(rule.PerMinute), Cost: 1, Window: time.Minute})
	}
	return e.quota(ctx, ev, rs, false)
}

func hostMatches(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:]) && len(host) > len(pattern)-1
	}
	return pattern == host
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func pathAllowed(allowed []string, p string) bool {
	if strings.Contains(p, "..") || strings.Contains(p, "//") {
		return false
	}
	for _, a := range allowed {
		if p == a || strings.HasPrefix(p, strings.TrimSuffix(a, "/")+"/") {
			return true
		}
	}
	return false
}

// SortedReasons is a helper for reports: reason -> count in stable order.
func SortedReasons(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PublicStatic returns the route when host, method and path name an
// anonymous static route. It deliberately ignores the expiry of the policy:
// the routes marked static are the pre-signed profile that may keep public
// static content available when nothing else can be decided.
func (e *Engine) PublicStatic(host, method, path string) (*policy.RoutePolicy, *policy.Route) {
	for _, p := range e.Set.Routes {
		for _, h := range p.Spec.Hosts {
			if h != host {
				continue
			}
			if rt, _, _ := matchRoute(p, method, path); rt != nil && rt.Static && rt.Auth == "anonymous" {
				return p, rt
			}
		}
	}
	return nil, nil
}
