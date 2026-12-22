// Package compile produces the content of a policy bundle from policy source:
// the source itself (every Go enforcement point re-compiles it with the same
// code, so they cannot disagree) and pre-digested sections for agents that do
// not carry the policy compiler (contracts §4.2).
package compile

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/sandbox"
)

// PolicyRef identifies the policy revision a bundle carries.
type PolicyRef struct {
	Number int64  `json:"number"`
	Hash   string `json:"hash"`
}

// Service is the registry entry a connector needs.
type Service struct {
	Name        string               `json:"name"`
	Site        string               `json:"site"`
	Protocol    string               `json:"protocol"`
	Destination string               `json:"destination"`
	Critical    bool                 `json:"critical"`
	Limits      policy.ServiceLimits `json:"limits"`
	// Policies names the access rules that open the service. A grant
	// issued under a rule that is no longer listed opens nothing, so a
	// release that withdraws a rule also ends what was issued under it.
	Policies []string `json:"policies"`
	// Modbus is what may be read from an industrial device.
	Modbus *policy.ModbusRule `json:"modbus,omitempty"`
}

// Workload is what a host agent needs to contain and verify a workload.
type Workload struct {
	Name        string          `json:"name"`
	Site        string          `json:"site"`
	ImageDigest string          `json:"imageDigest"`
	Profile     string          `json:"profile"`
	Sandbox     sandbox.Profile `json:"sandbox"`
	Probes      []policy.Probe  `json:"probes"`
	// Nftables is the output chain host agents apply for the workload's
	// account (empty when the workload has no account of its own).
	Nftables string `json:"nftables,omitempty"`
}

// Content is the bundle content.
type Content struct {
	Policy    PolicyRef  `json:"policy"`
	Source    string     `json:"source,omitempty"`
	Services  []Service  `json:"services"`
	Workloads []Workload `json:"workloads"`
}

// Result of compiling source.
type Result struct {
	Set     *policy.Set
	Issues  []policy.Issue
	Content Content
	// Hash identifies the source: "sha256:<hex>" over the canonical compiled
	// documents, so formatting changes do not create a new revision.
	Hash string
}

// ErrInvalid is returned when the source has errors; Issues has the details.
var ErrInvalid = errors.New("compile: policy has errors")

// Source parses, validates and digests policy source for one tenant and
// environment.
func Source(tenant, environment string, src []byte) (*Result, error) {
	draft, issues := policy.Parse(src)
	res := &Result{Issues: issues}
	if policy.HasErrors(issues) {
		return res, ErrInvalid
	}
	set, cissues := policy.Compile(tenant, environment, draft)
	res.Issues = append(res.Issues, cissues...)
	if policy.HasErrors(res.Issues) {
		return res, ErrInvalid
	}
	res.Set = set
	h, err := hashSet(set)
	if err != nil {
		return res, err
	}
	res.Hash = h
	res.Content = Content{Source: string(src), Services: []Service{}, Workloads: []Workload{}}
	for _, name := range set.ServiceNames() {
		s := set.Services[name]
		if s.Spec.Exposure != "private" {
			continue
		}
		l := s.Spec.Limits
		if l.MaxFlowsPerSession == 0 {
			l.MaxFlowsPerSession = 8
		}
		if l.IdleTimeoutSeconds == 0 {
			l.IdleTimeoutSeconds = 600
		}
		if l.ConnectTimeoutSeconds == 0 {
			l.ConnectTimeoutSeconds = 5
		}
		rules := []string{}
		for _, a := range set.Access {
			if a.Spec.Service == name {
				rules = append(rules, a.Metadata.Name)
			}
		}
		sort.Strings(rules)
		res.Content.Services = append(res.Content.Services, Service{
			Name: name, Site: s.Spec.Site, Protocol: s.Spec.Protocol, Destination: s.Spec.Destination, Critical: s.Spec.Critical, Limits: l, Policies: rules, Modbus: s.Spec.Modbus,
		})
	}
	for _, name := range set.WorkloadNames() {
		w := set.Workloads[name]
		probes := w.Spec.Probes
		if probes == nil {
			probes = []policy.Probe{}
		}
		res.Content.Workloads = append(res.Content.Workloads, Workload{
			Name: name, Site: w.Spec.Site, ImageDigest: w.Spec.ImageDigest, Profile: w.Spec.Profile,
			Sandbox: sandbox.ForWorkload(w), Probes: probes, Nftables: sandbox.Nftables(w, EgressTargets(set, name)),
		})
	}
	return res, nil
}

func hashSet(set *policy.Set) (string, error) {
	type doc struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Body any    `json:"body"`
	}
	var docs []doc
	for _, n := range set.ServiceNames() {
		docs = append(docs, doc{policy.KindService, n, set.Services[n]})
	}
	for _, n := range set.WorkloadNames() {
		docs = append(docs, doc{policy.KindWorkload, n, set.Workloads[n]})
	}
	for _, a := range set.Access {
		docs = append(docs, doc{policy.KindAccessPolicy, a.Metadata.Name, a})
	}
	for _, o := range set.Operations {
		docs = append(docs, doc{policy.KindOperationPolicy, o.Metadata.Name, o})
	}
	for _, r := range set.Routes {
		docs = append(docs, doc{policy.KindRoutePolicy, r.Metadata.Name, r})
	}
	for _, n := range set.WorkloadNames() {
		if e, ok := set.Egress[n]; ok {
			docs = append(docs, doc{policy.KindEgressPolicy, e.Metadata.Name, e})
		}
	}
	for _, d := range set.Denies {
		docs = append(docs, doc{policy.KindMandatoryDeny, d.Metadata.Name, d})
	}
	// Reviewers approve the tests together with what they test.
	for _, t := range set.Tests {
		docs = append(docs, doc{policy.KindPolicyTest, t.Metadata.Name, t})
	}
	raw, err := json.Marshal(map[string]any{"tenant": set.Tenant, "environment": set.Environment, "documents": docs})
	if err != nil {
		return "", err
	}
	c, err := canon.Canonicalize(raw)
	if err != nil {
		return "", err
	}
	return "sha256:" + canon.HashBytes(c), nil
}

// FromContent rebuilds the policy set an enforcement point evaluates from
// bundle content.
func FromContent(tenant, environment string, raw json.RawMessage) (*policy.Set, *Content, error) {
	var c Content
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, nil, err
	}
	res, err := Source(tenant, environment, []byte(c.Source))
	if err != nil {
		if res != nil {
			for _, i := range res.Issues {
				if i.Severity == policy.SeverityError {
					err = fmt.Errorf("%w: %s", err, i)
					break
				}
			}
		}
		return nil, nil, err
	}
	return res.Set, &c, nil
}

// EgressTargets resolves the service rules of a workload's egress policy to
// literal addresses for network level enforcement. Host rules are left to the
// application intermediary, which checks the resolved address per connection.
func EgressTargets(set *policy.Set, workload string) []sandbox.EgressTarget {
	var out []sandbox.EgressTarget
	pol, ok := set.Egress[workload]
	if !ok {
		return out
	}
	for _, r := range pol.Spec.Allow {
		if r.Service == "" {
			continue
		}
		svc, ok := set.Services[r.Service]
		if !ok {
			continue
		}
		host, portStr, err := net.SplitHostPort(svc.Spec.Destination)
		if err != nil || net.ParseIP(host) == nil {
			continue
		}
		port, _ := strconv.Atoi(portStr)
		out = append(out, sandbox.EgressTarget{Comment: "service " + r.Service, Address: host, Port: port})
	}
	return out
}

// TargetEdge is the bundle target of the Go enforcement points (gateway,
// broker, egress proxy, relay): they evaluate the policy itself.
const TargetEdge = "edge"

// SiteTarget is the bundle target of connectors and host agents of a site.
func SiteTarget(site string) string { return "site:" + site }

// For returns the content a target receives. A site only learns about its own
// services and workloads and never receives the policy source: an instance
// that is taken over should not hand out the description of the rest of the
// system.
func (r *Result) For(target string, ref PolicyRef) Content {
	c := Content{Policy: ref, Services: []Service{}, Workloads: []Workload{}}
	if target == TargetEdge {
		c.Source = r.Content.Source
		c.Services = append(c.Services, r.Content.Services...)
		c.Workloads = append(c.Workloads, r.Content.Workloads...)
		return c
	}
	for _, s := range r.Content.Services {
		if SiteTarget(s.Site) == target {
			c.Services = append(c.Services, s)
		}
	}
	for _, w := range r.Content.Workloads {
		if SiteTarget(w.Site) == target {
			c.Workloads = append(c.Workloads, w)
		}
	}
	return c
}
