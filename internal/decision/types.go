// Package decision evaluates compiled policy. Evaluation is local (no call
// to a central service per request), deterministic and explainable: every
// decision carries the ordered trace of stages that produced it, so the same
// input can be replayed during an investigation or a simulation.
//
// The order of stages is fixed:
//
//  1. identity     - a verified identity belonging to this tenant
//  2. mandatory    - platform and tenant prohibitions; an explicit deny wins
//  3. environment  - the policy revision is valid and applies to this environment
//  4. service      - a rule exists for this caller, service and operation
//  5. object       - the caller may touch this particular object
//  6. quota        - there is budget left (atomic reservation)
//
// Nothing is allowed unless a rule allows it.
package decision

import (
	"sort"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/policy"
)

// Stages in evaluation order.
const (
	StageIdentity    = "identity"
	StageMandatory   = "mandatory"
	StageEnvironment = "environment"
	StageService     = "service"
	StageObject      = "object"
	StageQuota       = "quota"
)

// Reason codes. They are stable and safe to show to the caller.
const (
	ReasonOK                = "ok"
	ReasonUnverified        = "identity_unverified"
	ReasonTenant            = "tenant_mismatch"
	ReasonMandatoryDeny     = "mandatory_deny"
	ReasonEnvironment       = "environment_mismatch"
	ReasonPolicyExpired     = "policy_expired"
	ReasonNoPolicy          = "no_matching_policy"
	ReasonUnknownService    = "service_unknown"
	ReasonCaller            = "caller_not_declared_workload"
	ReasonDevice            = "device_not_verified"
	ReasonStaleAuth         = "authentication_too_old"
	ReasonRisk              = "risk_too_high"
	ReasonWindow            = "outside_time_window"
	ReasonPurpose           = "purpose_not_allowed"
	ReasonObject            = "object_not_accessible"
	ReasonCondition         = "business_condition_not_met"
	ReasonAmount            = "amount_exceeds_limit"
	ReasonBudget            = "budget_exhausted"
	ReasonDependency        = "dependency_unavailable"
	ReasonRouteUnknown      = "route_not_allowed"
	ReasonMethod            = "method_not_allowed"
	ReasonAuthRequired      = "authentication_required"
	ReasonEgress            = "egress_not_allowed"
	ReasonEgressProtected   = "egress_destination_protected"
	ReasonEvaluationTimeout = "evaluation_timeout"
)

// Outcome of one stage.
const (
	Pass = "pass"
	Deny = "deny"
)

// Step is one line of the decision trace.
type Step struct {
	Stage   string `json:"stage"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// GrantTemplate tells the issuer what grant to mint for an allow decision.
type GrantTemplate struct {
	Audience string        `json:"audience"`
	TTL      time.Duration `json:"ttl"`
	MaxUses  int           `json:"maxUses"`
	Critical bool          `json:"critical,omitempty"`
	Limits   *grant.Limits `json:"limits,omitempty"`
}

// Decision is the result of an evaluation.
type Decision struct {
	Allow    bool   `json:"allow"`
	Reason   string `json:"reason"`
	Stage    string `json:"stage"`
	Policy   string `json:"policy,omitempty"`
	Revision int64  `json:"revision"`
	Trace    []Step `json:"trace"`
	// NeedsApproval is set on an allow decision whose effect is large enough
	// to require an independent confirmation on a trusted surface.
	NeedsApproval bool                 `json:"needsApproval,omitempty"`
	Binding       bool                 `json:"binding,omitempty"`
	Grant         *GrantTemplate       `json:"grant,omitempty"`
	Reservations  []budget.Reservation `json:"reservations,omitempty"`
	RetryAfter    time.Duration        `json:"retryAfter,omitempty"`
	Elapsed       time.Duration        `json:"elapsed,omitempty"`
}

// Device is the state of the device a user acts from.
type Device struct {
	ID       string `json:"id,omitempty"`
	Verified bool   `json:"verified,omitempty"`
}

// Identity is what authentication established. Nothing in it comes from the
// request body; the gateway or broker fills it from a verified credential.
type Identity struct {
	Verified    bool      `json:"verified"`
	Tenant      string    `json:"tenant"`
	Environment string    `json:"environment"`
	Subject     string    `json:"subject"`
	Groups      []string  `json:"groups,omitempty"`
	Roles       []string  `json:"roles,omitempty"`
	Agent       string    `json:"agent,omitempty"`
	Workload    string    `json:"workload,omitempty"`
	Device      Device    `json:"device,omitempty"`
	AuthTime    time.Time `json:"authTime,omitempty"`
	Risk        string    `json:"risk,omitempty"`
}

// Principals lists every principal selector the identity satisfies.
func (i Identity) Principals() []string {
	if !i.Verified {
		return nil
	}
	out := []string{policy.PrincipalAnyAuthenticated}
	if i.Subject != "" {
		out = append(out, "user:"+i.Subject)
	}
	for _, g := range i.Groups {
		out = append(out, "group:"+g)
	}
	for _, r := range i.Roles {
		out = append(out, "role:"+r)
		if r == "customer" {
			out = append(out, policy.PrincipalCustomer)
		}
	}
	if i.Agent != "" {
		out = append(out, "agent:"+i.Agent)
	}
	if i.Workload != "" {
		out = append(out, "workload:"+i.Workload)
	}
	sort.Strings(out)
	return out
}

// Has reports whether the identity satisfies the principal selector.
func (i Identity) Has(principal string) bool {
	for _, p := range i.Principals() {
		if p == principal {
			return true
		}
	}
	return false
}

// Resource is the authoritative record of the object an operation touches.
// The broker loads it from its own source of truth; the application never
// supplies any of these fields.
type Resource struct {
	Type   string         `json:"type"`
	ID     string         `json:"id"`
	Found  bool           `json:"found"`
	Tenant string         `json:"tenant,omitempty"`
	Owner  string         `json:"owner,omitempty"`
	Attrs  map[string]any `json:"attrs,omitempty"`
}

// Bool reads a boolean attribute; anything else is false.
func (r Resource) Bool(name string) bool {
	b, _ := r.Attrs[name].(bool)
	return b
}

// OperationRequest asks whether a principal may perform a named operation on
// one object through a given workload.
type OperationRequest struct {
	Identity  Identity `json:"identity"`
	Workload  string   `json:"workload"`
	Operation string   `json:"operation"`
	Resource  Resource `json:"resource"`
	Amount    int64    `json:"amount,omitempty"`
}

// AccessRequest asks whether a principal may open a session to a private
// service.
type AccessRequest struct {
	Identity Identity `json:"identity"`
	Service  string   `json:"service"`
	Purpose  string   `json:"purpose,omitempty"`
}

// RouteRequest describes a public HTTP request after normalisation.
type RouteRequest struct {
	Identity Identity `json:"identity"`
	Host     string   `json:"host"`
	Method   string   `json:"method"`
	Path     string   `json:"path"`
	// Client identifies the anonymous caller for budgeting (for example the
	// address taken from a trusted proxy).
	Client string `json:"client,omitempty"`
}

// RouteDecision adds the matched route to a Decision.
type RouteDecision struct {
	Decision
	Route    *policy.Route       `json:"-"`
	Policy   *policy.RoutePolicy `json:"-"`
	Workload string              `json:"workload,omitempty"`
	Params   map[string]string   `json:"params,omitempty"`
}

// EgressRequest describes one new outbound connection of a workload. IP is
// the final address after resolution and redirects.
type EgressRequest struct {
	Workload string `json:"workload"`
	Service  string `json:"service,omitempty"`
	Host     string `json:"host,omitempty"`
	IP       string `json:"ip,omitempty"`
	Port     int    `json:"port,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
}

// EgressDecision adds routing information for an allowed connection.
type EgressDecision struct {
	Decision
	// Destination is the registry address for a service rule.
	Destination string `json:"destination,omitempty"`
	// NetworkOnly is set when the rule restricts methods or paths but the
	// request carried none: only network level information was available, so
	// the application level restriction has not been enforced here.
	NetworkOnly bool `json:"networkOnly,omitempty"`
}
