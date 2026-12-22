// Package netinv is the inventory of what a host cannot see from the inside
// (specification §5.2): the security groups, load balancers and VPN of a
// cloud account and the ports a container runtime publishes.
//
// STIT holds no cloud credentials for this. Somebody who may read the account
// saves the answers of the provider's own tool, and Parse takes from them the
// openings and nothing else. That matters: `docker inspect` contains the
// environment of every container and the description of an AWS VPN connection
// its pre-shared keys. Judge compares the openings with the policy.
package netinv

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/brstic/stit/internal/netguard"
	"github.com/brstic/stit/internal/policy"
)

// Kinds of openings.
const (
	SecurityGroup = "security-group"
	PublishedPort = "published-port"
	LoadBalancer  = "load-balancer"
	// VPN has no addresses of its own: Sources is the network at its other end.
	VPN = "vpn"
)

// Bounds of one report.
const (
	MaxOpenings = 2000
	MaxEntries  = 1000 // addresses, sources or notes in one list
)

// Opening lets somebody in: connections from Sources to the ports of
// Addresses.
type Opening struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Addresses of the machine behind the opening, all of them: a service
	// listening on one may be reached over another.
	Addresses []string `json:"addresses,omitempty"`
	Protocol  string   `json:"protocol,omitempty"` // tcp, udp or any
	FromPort  int      `json:"fromPort,omitempty"`
	ToPort    int      `json:"toPort,omitempty"`
	// Sources are networks, or names (a security group, a prefix list) whose
	// addresses the export does not tell.
	Sources []string `json:"sources,omitempty"`
	// Internet: the way in starts on the public internet.
	Internet bool `json:"internet,omitempty"`
}

// Report is what was found at one site by one source.
type Report struct {
	Site string `json:"site"`
	// Source names the account, region or host; a new report of the same
	// source replaces the previous one.
	Source   string    `json:"source"`
	Openings []Opening `json:"openings"`
	// Notes say what the export leaves open.
	Notes []string `json:"notes,omitempty"`
}

// Concern is an opening that leads around the connector to a private service.
type Concern struct {
	Service  string `json:"service"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// Check validates a report received from outside.
func (r *Report) Check() error {
	if r.Site == "" || len(r.Site) > 100 || r.Source == "" || len(r.Source) > 100 || strings.ContainsAny(r.Source, "/\n") {
		return fmt.Errorf("site and source are required, at most 100 characters each and without a slash")
	}
	if len(r.Openings) > MaxOpenings || len(r.Notes) > MaxEntries {
		return fmt.Errorf("at most %d openings and %d notes in one report", MaxOpenings, MaxEntries)
	}
	for i, o := range r.Openings {
		bad := func(what string) error { return fmt.Errorf("opening %d (%.80q): %s", i, o.Name, what) }
		if o.Name == "" || len(o.Name) > 300 || len(o.Addresses) > MaxEntries || len(o.Sources) > MaxEntries {
			return bad("the name is missing, or something is too long")
		}
		switch o.Kind {
		case VPN:
			continue
		case SecurityGroup, PublishedPort, LoadBalancer:
		default:
			return bad("unknown kind")
		}
		if o.Protocol != "tcp" && o.Protocol != "udp" && o.Protocol != "any" {
			return bad("the protocol is tcp, udp or any")
		}
		if o.FromPort < 0 || o.ToPort > 65535 || o.FromPort > o.ToPort {
			return bad("the ports are not a range")
		}
		for _, a := range o.Addresses {
			if _, err := netip.ParseAddr(a); err != nil {
				return bad("not an address: " + strconv.Quote(a))
			}
		}
	}
	return nil
}

// Judge returns the openings through which a private service of the site can
// be reached without the connector. An opening for one address, or for a named
// group, is how a connector itself gets in; it is not reported.
func Judge(set *policy.Set, r *Report) []Concern {
	out := []Concern{}
	for _, name := range set.ServiceNames() {
		svc := set.Services[name].Spec
		if svc.Exposure != "private" || svc.Site != r.Site {
			continue
		}
		dest, err := netip.ParseAddrPort(svc.Destination)
		if err != nil || dest.Addr().IsLoopback() {
			continue
		}
		other := "udp"
		if svc.Protocol == policy.ProtocolUDP {
			other = "tcp"
		}
		for _, o := range r.Openings {
			if o.Kind == VPN || o.Protocol == other || int(dest.Port()) < o.FromPort || int(dest.Port()) > o.ToPort || !has(o.Addresses, dest.Addr()) {
				continue
			}
			var wide []string
			for _, s := range o.Sources {
				if p, err := netip.ParsePrefix(s); err == nil && !p.IsSingleIP() {
					wide = append(wide, s)
				}
			}
			if len(wide) == 0 && !o.Internet {
				continue
			}
			c := Concern{Service: name, Severity: "medium"}
			from := strings.Join(wide, ", ")
			if o.Internet {
				c.Severity = "high"
				if from != "" {
					from = " (" + from + ")"
				}
				from = "the internet" + from
			}
			c.Detail = fmt.Sprintf("%s %s lets %s in to %s", strings.ReplaceAll(o.Kind, "-", " "), o.Name, from, dest)
			if vpns := behind(r, wide); len(vpns) > 0 && !o.Internet {
				c.Detail += ", which includes the other end of VPN " + strings.Join(vpns, ", ")
			}
			out = append(out, c)
		}
	}
	return out
}

func has(addresses []string, want netip.Addr) bool {
	for _, a := range addresses {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Unmap() == want.Unmap() {
			return true
		}
	}
	return false
}

func behind(r *Report, wide []string) []string {
	var out []string
	for _, o := range r.Openings {
		if o.Kind == VPN && overlap(o.Sources, wide) {
			out = append(out, o.Name)
		}
	}
	sort.Strings(out)
	return out
}

func overlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			p, err1 := netip.ParsePrefix(x)
			q, err2 := netip.ParsePrefix(y)
			if err1 == nil && err2 == nil && p.Overlaps(q) {
				return true
			}
		}
	}
	return false
}

// public reports whether a network is more than one address and has some
// outside the organisation's own space. A range that starts inside it and is
// wider does.
func public(cidr string) (is, v6 bool) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || p.IsSingleIP() {
		return false, false
	}
	p = p.Masked()
	last := p.Addr().AsSlice()
	for i := p.Bits(); i < len(last)*8; i++ {
		last[i/8] |= 1 << (7 - i%8)
	}
	end, _ := netip.AddrFromSlice(last)
	first := netguard.Classify(p.Addr())
	return p.Bits() < 7 || first == netguard.Public || netguard.Classify(end) != first, p.Addr().Is6()
}
