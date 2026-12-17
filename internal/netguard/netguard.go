// Package netguard classifies IP addresses so that egress decisions and
// policy validation agree on which destinations are never acceptable targets
// for an application: loopback, link-local (including cloud metadata),
// multicast, unspecified and documentation ranges. The check is always made
// on the final resolved address of every new connection, never on a name.
package netguard

import "net/netip"

// Class is the coarse category of an address.
type Class string

const (
	Loopback    Class = "loopback"
	LinkLocal   Class = "link-local"
	Metadata    Class = "metadata"
	Private     Class = "private"
	CGNAT       Class = "cgnat"
	Multicast   Class = "multicast"
	Unspecified Class = "unspecified"
	Reserved    Class = "reserved"
	Public      Class = "public"
)

var (
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // AWS, GCP, Azure, OpenStack
		netip.MustParseAddr("169.254.170.2"),   // ECS task credentials
		netip.MustParseAddr("100.100.100.200"), // Alibaba
		netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	}
	cgnat    = netip.MustParsePrefix("100.64.0.0/10")
	reserved = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can smuggle an IPv4 target
	}
)

// Classify returns the class of ip. IPv4-mapped IPv6 addresses are unwrapped
// first so that ::ffff:127.0.0.1 is loopback, not "public IPv6".
func Classify(ip netip.Addr) Class {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return Reserved
	}
	for _, m := range metadataAddrs {
		if ip == m {
			return Metadata
		}
	}
	switch {
	case ip.IsUnspecified():
		return Unspecified
	case ip.IsLoopback():
		return Loopback
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return LinkLocal
	case ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return Multicast
	case ip.IsPrivate():
		return Private
	case cgnat.Contains(ip):
		return CGNAT
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return Reserved
		}
	}
	return Public
}

// Protected reports whether an application must never be allowed to open a
// connection to ip, whatever its egress policy says.
func Protected(ip netip.Addr) bool {
	switch Classify(ip) {
	case Loopback, LinkLocal, Metadata, Multicast, Unspecified, Reserved:
		return true
	}
	return false
}

// Internal reports whether ip is inside an organisation's own address space
// (private or carrier grade NAT). Such destinations are only reachable when
// they are registered services.
func Internal(ip netip.Addr) bool {
	c := Classify(ip)
	return c == Private || c == CGNAT
}

// IsLoopbackHost reports whether host is a loopback address literal or the
// name localhost.
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
