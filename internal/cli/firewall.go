package cli

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/sandbox"
)

// policyFirewall writes the rules of the router of a site, for whoever
// administers it to load.
func policyFirewall(e *Env, args []string) error {
	fs := e.flagSet("policy firewall", "policy firewall --tenant T --site SITE --connector IP... --out IP:PORT... [--host WORKLOAD=IP]... FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	tenant := fs.String("tenant", "", "organisation the documents belong to")
	site := fs.String("site", "", "site whose router this is")
	var connectors, out, hosts list
	fs.Var(&connectors, "connector", "address of a connector of the site (repeatable)")
	fs.Var(&out, "out", "address and port of a relay or of the control plane, where the connectors dial (repeatable)")
	fs.Var(&hosts, "host", "address a workload runs on, as in shop-web=10.0.3.21, for services its egress policy names (repeatable)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *tenant == "" || *site == "" || len(connectors) == 0 || len(out) == 0 || len(pos) == 0 {
		return usagef("--tenant, --site, --connector, --out and policy files are required")
	}
	f := sandbox.SiteFirewall{Site: *site}
	for _, c := range connectors {
		a, err := netip.ParseAddr(c)
		if err != nil || a.Zone() != "" {
			return usagef("--connector must be an IP address (got %q)", c)
		}
		f.Connectors = append(f.Connectors, a.Unmap())
	}
	for _, o := range out {
		a, err := netip.ParseAddrPort(o)
		if err != nil || a.Port() == 0 || a.Addr().Zone() != "" {
			return usagef("--out must be IP:PORT, a router does not follow names (got %q)", o)
		}
		f.Out = append(f.Out, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
	}
	res, err := compileLocal(e, *tenant, u.env, pos)
	if err != nil {
		return err
	}
	at := map[string][]netip.Addr{}
	for _, h := range hosts {
		name, addr, _ := strings.Cut(h, "=")
		a, err := netip.ParseAddr(addr)
		if err != nil || a.Zone() != "" {
			return usagef("--host must be WORKLOAD=IP (got %q)", h)
		}
		if res.Set.Workloads[name] == nil {
			return usagef("--host: the policy has no workload %q", name)
		}
		at[name] = append(at[name], a.Unmap())
	}
	for _, name := range res.Set.ServiceNames() {
		svc := res.Set.Services[name]
		if svc.Spec.Site != *site || svc.Spec.Exposure != "private" {
			continue
		}
		dest, err := netip.ParseAddrPort(svc.Spec.Destination)
		if err != nil || dest.Addr().IsLoopback() {
			e.errf("%s is left out: %q is not an address the router passes on\n", name, svc.Spec.Destination)
			continue
		}
		s := sandbox.SiteService{Name: name, Address: netip.AddrPortFrom(dest.Addr().Unmap(), dest.Port()), UDP: svc.Spec.Protocol == policy.ProtocolUDP, Clients: map[string][]netip.Addr{}}
		for _, w := range slices.Sorted(maps.Keys(res.Set.Workloads)) {
			if !slices.ContainsFunc(compile.EgressTargets(res.Set, w), func(t sandbox.EgressTarget) bool { return t.Comment == "service "+name }) {
				continue
			}
			if len(at[w]) == 0 {
				e.errf("%s may connect to %s by its egress policy, but --host does not say where it runs: it will be refused\n", w, name)
				continue
			}
			s.Clients[w] = at[w]
		}
		f.Services = append(f.Services, s)
	}
	if len(f.Services) == 0 {
		return usagef("the policy has no private service at site %q", *site)
	}
	e.outf("%s", f.Nftables())
	return nil
}
