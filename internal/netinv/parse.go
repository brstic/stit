package netinv

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/brstic/stit/internal/netguard"
)

// Only what is named here is read; the rest of an export is dropped.
type awsExport struct {
	NextToken      string
	NextMarker     string
	SecurityGroups []struct {
		GroupId, GroupName string
		IpPermissions      []awsPermission
	}
	NetworkInterfaces []struct {
		NetworkInterfaceId string
		Groups             []struct{ GroupId string }
		PrivateIpAddresses []struct {
			PrivateIpAddress string
			Association      struct{ PublicIp string }
		}
		Ipv6Addresses []struct{ Ipv6Address string }
	}
	LoadBalancers []struct {
		LoadBalancerName, Scheme string
		SecurityGroups           []string
	}
	VpnConnections []struct {
		VpnConnectionId, State string
		Routes                 []struct{ DestinationCidrBlock string }
	}
}

type awsPermission struct {
	IpProtocol       string
	FromPort, ToPort *int
	IpRanges         []struct{ CidrIp string }
	Ipv6Ranges       []struct{ CidrIpv6 string }
	UserIdGroupPairs []struct{ GroupId string }
	PrefixListIds    []struct{ PrefixListId string }
}

type dockerContainer struct {
	Name            string
	NetworkSettings *struct {
		Ports map[string][]struct{ HostIp, HostPort string }
	}
}

// Parse reads exports and returns the openings in them. It understands
//
//	aws ec2 describe-security-groups, describe-network-interfaces and
//	describe-vpn-connections; aws elbv2 describe-load-balancers
//	docker inspect $(docker ps -q)
//	{"openings": [...]}, for everything else
//
// hostAddresses are the addresses of the machine docker runs on.
func Parse(site, source string, files [][]byte, hostAddresses []string) (*Report, error) {
	r := &Report{Site: site, Source: source, Openings: []Opening{}}
	var aws awsExport
	for i, raw := range files {
		if trimmed := strings.TrimSpace(string(raw)); strings.HasPrefix(trimmed, "[") {
			if err := r.docker(raw, hostAddresses); err != nil {
				return nil, fmt.Errorf("file %d: %w", i+1, err)
			}
			continue
		}
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil {
			return nil, fmt.Errorf("file %d is not JSON: %w", i+1, err)
		}
		if _, own := keys["openings"]; own {
			var given struct{ Openings []Opening }
			if err := json.Unmarshal(raw, &given); err != nil {
				return nil, fmt.Errorf("file %d: %w", i+1, err)
			}
			r.Openings = append(r.Openings, given.Openings...)
			continue
		}
		known := false
		for _, k := range []string{"SecurityGroups", "NetworkInterfaces", "LoadBalancers", "VpnConnections"} {
			_, there := keys[k]
			known = known || there
		}
		if !known {
			return nil, fmt.Errorf("file %d is none of the exports this command understands", i+1)
		}
		var one awsExport
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("file %d: %w", i+1, err)
		}
		if one.NextToken != "" || one.NextMarker != "" {
			return nil, fmt.Errorf("file %d is only a part of the answer (it names a next page); export it whole", i+1)
		}
		aws.SecurityGroups = append(aws.SecurityGroups, one.SecurityGroups...)
		aws.NetworkInterfaces = append(aws.NetworkInterfaces, one.NetworkInterfaces...)
		aws.LoadBalancers = append(aws.LoadBalancers, one.LoadBalancers...)
		aws.VpnConnections = append(aws.VpnConnections, one.VpnConnections...)
	}
	if err := r.aws(&aws); err != nil {
		return nil, err
	}
	return r, r.Check()
}

func (r *Report) note(format string, a ...any) { r.Notes = append(r.Notes, fmt.Sprintf(format, a...)) }

func (r *Report) aws(x *awsExport) error {
	// A rule says nothing until it is known which machine it stands before.
	if (len(x.SecurityGroups) > 0) != (len(x.NetworkInterfaces) > 0) {
		return errors.New("security groups and network interfaces are only useful together: export both describe-security-groups and describe-network-interfaces")
	}
	if len(x.LoadBalancers) > 0 && len(x.SecurityGroups) == 0 {
		return errors.New("what a load balancer reaches is seen from the security groups: export them and the network interfaces too")
	}
	facing := map[string][]string{} // group → balancers open to the internet
	for _, lb := range x.LoadBalancers {
		if lb.Scheme != "internet-facing" {
			continue
		}
		if len(lb.SecurityGroups) == 0 {
			r.note("load balancer %s faces the internet and has no security group: what it reaches is not known", lb.LoadBalancerName)
		}
		for _, g := range lb.SecurityGroups {
			facing[g] = append(facing[g], lb.LoadBalancerName)
		}
	}
	described := map[string]bool{}
	for _, g := range x.SecurityGroups {
		described[g.GroupId] = true
	}
	missing := map[string]bool{}
	for _, nic := range x.NetworkInterfaces {
		var addresses []string
		var public4, public6 bool
		for _, a := range nic.PrivateIpAddresses {
			addresses = append(addresses, a.PrivateIpAddress)
			if a.Association.PublicIp != "" {
				addresses, public4 = append(addresses, a.Association.PublicIp), true
			}
		}
		for _, a := range nic.Ipv6Addresses {
			addresses, public6 = append(addresses, a.Ipv6Address), true
		}
		for _, in := range nic.Groups {
			if !described[in.GroupId] && !missing[in.GroupId] {
				missing[in.GroupId] = true
				r.note("security group %s is attached to %s but is not in the export", in.GroupId, nic.NetworkInterfaceId)
			}
		}
		for _, g := range x.SecurityGroups {
			if !slices.ContainsFunc(nic.Groups, func(in struct{ GroupId string }) bool { return in.GroupId == g.GroupId }) {
				continue
			}
			for _, p := range g.IpPermissions {
				o := Opening{Kind: SecurityGroup, Name: g.GroupId + " (" + g.GroupName + ") at " + nic.NetworkInterfaceId, Addresses: addresses}
				if !p.ports(&o) {
					continue // ICMP and other protocols without ports
				}
				cidrs := []string{}
				for _, c := range p.IpRanges {
					cidrs = append(cidrs, c.CidrIp)
				}
				for _, c := range p.Ipv6Ranges {
					cidrs = append(cidrs, c.CidrIpv6)
				}
				for _, c := range cidrs {
					is, v6 := public(c)
					o.Internet = o.Internet || is && (v6 && public6 || !v6 && public4)
				}
				o.Sources = cidrs
				for _, l := range p.PrefixListIds {
					o.Sources = append(o.Sources, l.PrefixListId)
					r.note("%s lets in prefix list %s, whose addresses are not in the export", o.Name, l.PrefixListId)
				}
				for _, from := range p.UserIdGroupPairs {
					o.Sources = append(o.Sources, from.GroupId)
					for _, lb := range facing[from.GroupId] {
						b := o
						b.Kind, b.Name, b.Sources, b.Internet = LoadBalancer, lb+" (through "+g.GroupId+" at "+nic.NetworkInterfaceId+")", []string{from.GroupId}, true
						r.Openings = append(r.Openings, b)
					}
				}
				r.Openings = append(r.Openings, o)
			}
		}
	}
	for _, v := range x.VpnConnections {
		if v.State == "deleted" || v.State == "deleting" {
			continue
		}
		o := Opening{Kind: VPN, Name: v.VpnConnectionId}
		for _, route := range v.Routes {
			o.Sources = append(o.Sources, route.DestinationCidrBlock)
		}
		if len(o.Sources) == 0 {
			r.note("VPN %s has no static routes: the network at its other end is not known", v.VpnConnectionId)
		}
		r.Openings = append(r.Openings, o)
	}
	return nil
}

// ports takes over the protocol and the ports; false if there are none.
func (p *awsPermission) ports(o *Opening) bool {
	switch p.IpProtocol {
	case "-1":
		o.Protocol, o.FromPort, o.ToPort = "any", 0, 65535
		return true
	case "tcp", "6":
		o.Protocol = "tcp"
	case "udp", "17":
		o.Protocol = "udp"
	default:
		return false
	}
	o.FromPort, o.ToPort = 0, 65535
	if p.FromPort != nil && p.ToPort != nil && *p.FromPort >= 0 {
		o.FromPort, o.ToPort = *p.FromPort, *p.ToPort
	}
	return true
}

func (r *Report) docker(raw []byte, host []string) error {
	var containers []dockerContainer
	if err := json.Unmarshal(raw, &containers); err != nil {
		return err
	}
	for _, c := range containers {
		if c.NetworkSettings == nil {
			return errors.New("a list, but not the answer of docker inspect for containers")
		}
		ports := make([]string, 0, len(c.NetworkSettings.Ports))
		for p := range c.NetworkSettings.Ports {
			ports = append(ports, p)
		}
		slices.Sort(ports)
		for _, inside := range ports {
			_, proto, _ := strings.Cut(inside, "/")
			if proto != "tcp" && proto != "udp" {
				continue
			}
			for _, b := range c.NetworkSettings.Ports[inside] {
				port, err := strconv.Atoi(b.HostPort)
				if err != nil {
					return fmt.Errorf("container %s publishes port %q", c.Name, b.HostPort)
				}
				o := Opening{Kind: PublishedPort, Name: fmt.Sprintf("%s of container %s", inside, strings.TrimPrefix(c.Name, "/")), Protocol: proto, FromPort: port, ToPort: port}
				ip, err := netip.ParseAddr(b.HostIp)
				switch {
				case err == nil && ip.IsLoopback():
					continue
				case err == nil && !ip.IsUnspecified():
					o.Addresses = []string{ip.String()}
				case len(host) == 0:
					return fmt.Errorf("container %s publishes a port on every address of its host: state them with --address", c.Name)
				default:
					o.Addresses = host
				}
				o.Sources = []string{"0.0.0.0/0", "::/0"}
				// Docker's own rules let everybody in who reaches the host;
				// from where the host is reached, they do not say.
				for _, a := range o.Addresses {
					ip, err := netip.ParseAddr(a)
					o.Internet = o.Internet || err == nil && netguard.Classify(ip) == netguard.Public
				}
				r.Openings = append(r.Openings, o)
			}
		}
	}
	return nil
}
