package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// Limits on what a single publication may contain.
const (
	MaxSourceBytes = 2 << 20
	MaxDocuments   = 8000
)

// Severity of an issue.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// Issue is a problem found while parsing or compiling. Errors block
// publication; warnings are shown to the reviewer.
type Issue struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Ref      string `json:"ref,omitempty"`
	Message  string `json:"message"`
}

func (i Issue) String() string {
	return fmt.Sprintf("%s %s %s: %s", i.Severity, i.Code, i.Ref, i.Message)
}

// HasErrors reports whether any issue blocks publication.
func HasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Severity == SeverityError {
			return true
		}
	}
	return false
}

// Draft is the set of parsed documents before cross checks.
type Draft struct {
	Services   []*Service
	Workloads  []*Workload
	Access     []*AccessPolicy
	Operations []*OperationPolicy
	Routes     []*RoutePolicy
	Egress     []*EgressPolicy
	Denies     []*MandatoryDeny
	Tests      []*PolicyTest
}

// Count returns the number of documents.
func (d *Draft) Count() int {
	return len(d.Services) + len(d.Workloads) + len(d.Access) + len(d.Operations) + len(d.Routes) + len(d.Egress) + len(d.Denies) + len(d.Tests)
}

type header struct {
	APIVersion string    `yaml:"apiVersion"`
	Kind       string    `yaml:"kind"`
	Metadata   yaml.Node `yaml:"metadata"`
	Spec       yaml.Node `yaml:"spec"`
}

type typed[S any] struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       S        `yaml:"spec"`
}

// Parse reads a multi document YAML (or JSON) stream. Every structural
// problem is reported as an error issue: unknown fields, duplicate keys,
// aliases, an unsupported apiVersion or kind. A draft with errors must not be
// compiled.
func Parse(src []byte) (*Draft, []Issue) {
	d := &Draft{}
	var issues []Issue
	fail := func(code, ref, format string, a ...any) {
		issues = append(issues, Issue{Severity: SeverityError, Code: code, Ref: ref, Message: fmt.Sprintf(format, a...)})
	}
	if len(src) > MaxSourceBytes {
		fail("source_too_large", "", "policy source exceeds %d bytes", MaxSourceBytes)
		return d, issues
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	for n := 1; ; n++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		ref := fmt.Sprintf("document %d", n)
		if err != nil {
			fail("syntax", ref, "%v", err)
			break
		}
		if n > MaxDocuments {
			fail("too_many_documents", "", "more than %d documents", MaxDocuments)
			break
		}
		if isEmptyDocument(&node) {
			continue
		}
		if hasAlias(&node) {
			fail("alias_not_allowed", ref, "YAML anchors and aliases are not allowed in policy")
			continue
		}
		raw, err := yaml.Marshal(&node)
		if err != nil {
			fail("syntax", ref, "%v", err)
			continue
		}
		var h header
		if err := node.Decode(&h); err != nil {
			fail("syntax", ref, "%v", err)
			continue
		}
		if h.APIVersion != APIVersion {
			fail("unsupported_version", ref, "apiVersion %q is not supported (want %s)", h.APIVersion, APIVersion)
			continue
		}
		var derr error
		switch h.Kind {
		case KindService:
			derr = decodeInto(raw, &d.Services, func(m Metadata, s ServiceSpec) *Service { return &Service{m, s} })
		case KindWorkload:
			derr = decodeInto(raw, &d.Workloads, func(m Metadata, s WorkloadSpec) *Workload { return &Workload{m, s} })
		case KindAccessPolicy:
			derr = decodeInto(raw, &d.Access, func(m Metadata, s AccessPolicySpec) *AccessPolicy { return &AccessPolicy{m, s} })
		case KindOperationPolicy:
			derr = decodeInto(raw, &d.Operations, func(m Metadata, s OperationPolicySpec) *OperationPolicy { return &OperationPolicy{m, s} })
		case KindRoutePolicy:
			derr = decodeInto(raw, &d.Routes, func(m Metadata, s RoutePolicySpec) *RoutePolicy { return &RoutePolicy{m, s} })
		case KindEgressPolicy:
			derr = decodeInto(raw, &d.Egress, func(m Metadata, s EgressPolicySpec) *EgressPolicy { return &EgressPolicy{m, s} })
		case KindMandatoryDeny:
			derr = decodeInto(raw, &d.Denies, func(m Metadata, s MandatoryDenySpec) *MandatoryDeny { return &MandatoryDeny{m, s} })
		case KindPolicyTest:
			derr = decodeInto(raw, &d.Tests, func(m Metadata, s PolicyTestSpec) *PolicyTest { return &PolicyTest{m, s} })
		default:
			fail("unknown_kind", ref, "kind %q is not part of %s", h.Kind, APIVersion)
			continue
		}
		if derr != nil {
			fail("schema", ref+" ("+h.Kind+")", "%v", derr)
		}
	}
	return d, issues
}

func decodeInto[S any, D any](raw []byte, dst *[]*D, build func(Metadata, S) *D) error {
	var t typed[S]
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&t); err != nil {
		return err
	}
	*dst = append(*dst, build(t.Metadata, t.Spec))
	return nil
}

func isEmptyDocument(n *yaml.Node) bool {
	if n.Kind == 0 {
		return true
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return true
		}
		c := n.Content[0]
		return c.Kind == yaml.ScalarNode && c.Tag == "!!null"
	}
	return false
}

func hasAlias(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasAlias(c) {
			return true
		}
	}
	return false
}
