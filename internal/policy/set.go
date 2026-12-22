package policy

import (
	"sort"
	"strings"
)

// Set is a compiled, internally consistent collection of documents for one
// tenant and environment.
type Set struct {
	Tenant      string
	Environment string

	Services   map[string]*Service
	Workloads  map[string]*Workload
	Access     []*AccessPolicy
	Operations []*OperationPolicy
	Routes     []*RoutePolicy
	Egress     map[string]*EgressPolicy // by workload
	Denies     []*MandatoryDeny
	Tests      []*PolicyTest
}

// ServiceNames returns service names in sorted order.
func (s *Set) ServiceNames() []string {
	out := make([]string, 0, len(s.Services))
	for n := range s.Services {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// WorkloadNames returns workload names in sorted order.
func (s *Set) WorkloadNames() []string {
	out := make([]string, 0, len(s.Workloads))
	for n := range s.Workloads {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// AccessFor returns the access policies of a service.
func (s *Set) AccessFor(service string) []*AccessPolicy {
	var out []*AccessPolicy
	for _, a := range s.Access {
		if a.Spec.Service == service {
			out = append(out, a)
		}
	}
	return out
}

// OperationsFor returns the operation policies of a workload.
func (s *Set) OperationsFor(workload string) []*OperationPolicy {
	var out []*OperationPolicy
	for _, o := range s.Operations {
		if o.Spec.Workload == workload {
			out = append(out, o)
		}
	}
	return out
}

// Glob matches s against a pattern in which '*' matches any run of
// characters. There are no other metacharacters.
func Glob(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, last)
}

func anyGlob(patterns []string, s string) bool {
	if len(patterns) == 0 {
		return true
	}
	for _, p := range patterns {
		if Glob(p, s) {
			return true
		}
	}
	return false
}

// DenyQuery is what a mandatory deny is matched against.
type DenyQuery struct {
	Principals []string // every principal form the identity satisfies
	Workload   string
	Operation  string
	Service    string
	Resource   string
}

// Matches reports whether the deny applies. An empty selector matches
// anything; a non empty selector must match the corresponding attribute.
func (d *MandatoryDeny) Matches(q DenyQuery) bool {
	sp := d.Spec
	if len(sp.Principals) > 0 {
		hit := false
		for _, p := range q.Principals {
			if anyGlob(sp.Principals, p) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if len(sp.Workloads) > 0 && (q.Workload == "" || !anyGlob(sp.Workloads, q.Workload)) {
		return false
	}
	if len(sp.Operations) > 0 && (q.Operation == "" || !anyGlob(sp.Operations, q.Operation)) {
		return false
	}
	if len(sp.Services) > 0 && (q.Service == "" || !anyGlob(sp.Services, q.Service)) {
		return false
	}
	if len(sp.Resources) > 0 && (q.Resource == "" || !anyGlob(sp.Resources, q.Resource)) {
		return false
	}
	return true
}

// FirstDeny returns the first mandatory deny matching q, or nil.
func (s *Set) FirstDeny(q DenyQuery) *MandatoryDeny {
	for _, d := range s.Denies {
		if d.Matches(q) {
			return d
		}
	}
	return nil
}
