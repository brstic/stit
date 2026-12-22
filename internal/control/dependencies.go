package control

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/store"
)

const (
	kindObserved = "observed-dependency"
	// dependencyTTL is how long a dependency is known after the last host
	// that saw it.
	dependencyTTL = 7 * 24 * time.Hour
	// maxObserved bounds the destinations kept per workload and host, so
	// that a workload that scans a network does not fill the store.
	maxObserved = 200
	// maxConnections bounds what is read from one inventory.
	maxConnections = 4096
)

// Observed is one destination a host agent saw a workload connect to. There
// is one document per host, written only by that host's reports.
type Observed struct {
	Instance    string    `json:"instance"`
	Host        string    `json:"host,omitempty"`
	Workload    string    `json:"workload"`
	Address     string    `json:"address"`
	Port        int       `json:"port"`
	Proto       string    `json:"proto,omitempty"` // empty for TCP
	Connections int       `json:"connections"`     // in the last report that had any
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	ExpiresAt   time.Time `json:"expiresAt"`
	// Full marks the last destination kept for this workload and host.
	Full bool `json:"full,omitempty"`
}

// Approval states of a dependency. None of them allows anything: what is
// allowed is decided by the EgressPolicy alone.
const (
	DependencyApproved     = "approved"
	DependencyUnapproved   = "unapproved"
	DependencyUndetermined = "undetermined"
)

// Dependency is what all hosts together saw, compared with the released policy.
type Dependency struct {
	Workload  string     `json:"workload"`
	Address   string     `json:"address"`
	Port      int        `json:"port"`
	Proto     string     `json:"proto,omitempty"`
	Service   string     `json:"service,omitempty"`
	State     string     `json:"state"`
	Note      string     `json:"note,omitempty"`
	FirstSeen time.Time  `json:"firstSeen"`
	LastSeen  time.Time  `json:"lastSeen"`
	ExpiresAt time.Time  `json:"expiresAt"`
	Sources   []Observed `json:"sources"`
}

// The two ways a destination over UDP is seen. Resolvers give a socket an
// address only to learn which route it would take.
const (
	protoUDP        = "udp"
	protoUDPConnect = "udp-connect"
)

// key names a destination among those of one workload.
func destinationKey(proto, address string, port int) string {
	k := net.JoinHostPort(address, strconv.Itoa(port))
	if proto != "" {
		k += "/" + proto
	}
	return k
}

// accounts maps the accounts of a site's workloads to their names. The
// workload is known by its account, as in the host's network rules; what any
// other account does is not about a workload.
func accounts(inst *Instance, res *compile.Result) map[int]string {
	owner := map[int]string{}
	for name, w := range res.Set.Workloads {
		if w.Spec.Site != inst.Site || w.Spec.Sandbox.User == nil {
			continue
		}
		uid := w.Spec.Sandbox.User.UID
		if _, twice := owner[uid]; twice {
			owner[uid] = "" // the account does not say which workload it was
			continue
		}
		owner[uid] = name
	}
	return owner
}

// absorbConnections records where the workloads of a site connect to.
func (s *Server) absorbConnections(tx store.Tx, env string, inst *Instance, owner map[int]string, inv *Inventory) error {
	now := s.now()
	old, err := listEnv[Observed](tx, kindObserved, env)
	if err != nil {
		return err
	}
	id := func(o *Observed) string {
		return envID(env, o.Instance+"/"+o.Workload+"/"+destinationKey(o.Proto, o.Address, o.Port))
	}
	known, kept := map[string]Observed{}, map[string]int{}
	for _, o := range old {
		if !now.Before(o.ExpiresAt) {
			if err := tx.DeleteDoc(kindObserved, id(&o)); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			continue
		}
		if o.Instance == inst.Name {
			known[id(&o)] = o
			kept[o.Workload]++
		}
	}
	seen := map[string]*Observed{}
	var order []string
	for i, c := range inv.Connections {
		if i == maxConnections {
			break
		}
		a, err := netip.ParseAddr(c.Address)
		name := owner[c.UID]
		if err != nil || a.Zone() != "" || name == "" || c.Port < 1 || c.Port > 65535 || c.Count < 1 || (c.Proto != "" && c.Proto != protoUDP && c.Proto != protoUDPConnect) {
			continue
		}
		if a = a.Unmap(); a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		o := &Observed{Instance: inst.Name, Host: inv.Host.Hostname, Workload: name, Address: a.String(), Port: c.Port, Proto: c.Proto, Connections: c.Count, FirstSeen: now, LastSeen: now, ExpiresAt: now.Add(dependencyTTL)}
		k := id(o)
		if before := seen[k]; before != nil {
			before.Connections += c.Count
			continue
		}
		if was, ok := known[k]; ok {
			o.FirstSeen, o.Full = was.FirstSeen, was.Full
		} else {
			if kept[name] >= maxObserved {
				continue
			}
			kept[name]++
			o.Full = kept[name] == maxObserved
		}
		seen[k] = o
		order = append(order, k)
	}
	for _, k := range order {
		if _, err := tx.PutDoc(kindObserved, k, seen[k], store.AnyVersion); err != nil {
			return err
		}
	}
	return nil
}

// dependencies joins what the hosts saw and compares it with the policy now
// in force, so a release that approves a destination settles it at once.
func (s *Server) dependencies(tx store.Tx, env string, res *compile.Result) ([]Dependency, error) {
	obs, err := listEnv[Observed](tx, kindObserved, env)
	if err != nil {
		return nil, err
	}
	now := s.now()
	by := map[string]*Dependency{}
	out := []Dependency{}
	for _, o := range obs {
		if !now.Before(o.ExpiresAt) {
			continue
		}
		k := o.Workload + "/" + destinationKey(o.Proto, o.Address, o.Port)
		d := by[k]
		if d == nil {
			d = &Dependency{Workload: o.Workload, Address: o.Address, Port: o.Port, Proto: o.Proto, FirstSeen: o.FirstSeen, LastSeen: o.LastSeen, ExpiresAt: o.ExpiresAt}
			d.State, d.Service, d.Note = judgeDependency(res.Set, o.Workload, o.Proto, o.Address, o.Port)
			by[k] = d
		}
		if o.FirstSeen.Before(d.FirstSeen) {
			d.FirstSeen = o.FirstSeen
		}
		if o.LastSeen.After(d.LastSeen) {
			d.LastSeen, d.ExpiresAt = o.LastSeen, o.ExpiresAt
		}
		d.Sources = append(d.Sources, o)
	}
	for _, d := range by {
		sort.Slice(d.Sources, func(i, j int) bool { return d.Sources[i].Instance < d.Sources[j].Instance })
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Workload != b.Workload {
			return a.Workload < b.Workload
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Proto < b.Proto
	})
	return out, nil
}

// judgeDependency compares one destination with the workload's EgressPolicy.
// The host sees addresses; a rule that names a host cannot be compared with
// them here, and saying "approved" would be a guess.
func judgeDependency(set *policy.Set, workload, proto, address string, port int) (state, service, note string) {
	switch {
	case proto == protoUDP && port == 53:
		return DependencyUndetermined, "", "a name server; whether it is the one of this host is not known here"
	case proto == protoUDP:
		return DependencyUnapproved, "", "a policy allows TCP only"
	case proto == protoUDPConnect:
		return DependencyUndetermined, "", "a UDP socket was given this address; whether anything was sent is not known here"
	}
	same := func(host string) bool {
		a, err := netip.ParseAddr(host)
		return err == nil && a.Unmap().String() == address
	}
	for _, name := range set.ServiceNames() {
		svc := set.Services[name].Spec
		if h, p := splitHostPort(svc.Destination); p == port && same(h) && svc.Protocol != policy.ProtocolUDP {
			service = name
			break
		}
	}
	pol := set.Egress[workload]
	if pol == nil {
		return DependencyUnapproved, service, ""
	}
	named := ""
	for _, r := range pol.Spec.Allow {
		host, ports := r.Host, r.Ports
		if r.Service != "" {
			svc := set.Services[r.Service]
			if svc == nil {
				continue
			}
			h, p := splitHostPort(svc.Spec.Destination)
			host, ports = h, []int{p}
		}
		fits := len(ports) == 0
		for _, p := range ports {
			fits = fits || p == port
		}
		if !fits {
			continue
		}
		if same(host) {
			return DependencyApproved, service, ""
		}
		if _, err := netip.ParseAddr(host); err != nil {
			named = host
		}
	}
	if named != "" && service == "" {
		return DependencyUndetermined, "", "the policy allows " + named + " on this port by name; whether this is its address is not known here"
	}
	return DependencyUnapproved, service, ""
}

// findings are the stored ones and those that follow from what was observed.
func (s *Server) findings(tx store.Tx, env string, res *compile.Result) ([]exposure.Finding, error) {
	out, err := listEnv[exposure.Finding](tx, kindFinding, env)
	if err != nil || res == nil {
		return out, err
	}
	opened, err := s.networkFindings(tx, env, res)
	if err != nil {
		return nil, err
	}
	out = append(out, opened...)
	deps, err := s.dependencies(tx, env, res)
	if err != nil {
		return nil, err
	}
	for _, d := range deps {
		to := destinationKey(d.Proto, d.Address, d.Port)
		if d.State == DependencyUnapproved {
			detail := d.Workload + " → " + to
			if d.Service != "" {
				detail += " (service " + d.Service + ")"
			}
			detail += fmt.Sprintf(", seen on %d host(s), last on %s", len(d.Sources), d.LastSeen.UTC().Format("2006-01-02 15:04 UTC"))
			out = append(out, exposure.Finding{ID: "dependency-" + d.Workload + "-" + to, Kind: "unapproved-dependency", Subject: d.Workload, Detail: detail, Severity: "medium", SeenAt: d.LastSeen})
		}
		for _, src := range d.Sources {
			if src.Full {
				out = append(out, exposure.Finding{ID: "dependencies-" + d.Workload + "-" + src.Instance, Kind: "unapproved-dependency", Subject: d.Workload, Severity: "high", SeenAt: src.LastSeen,
					Detail: fmt.Sprintf("%s connects to at least %d destinations from %s; further ones are not recorded", d.Workload, maxObserved, src.Instance)})
			}
		}
	}
	started, err := s.programFindings(tx, env, res)
	return append(out, started...), err
}

func (s *Server) listDependencies(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	out := []Dependency{}
	err := s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil || res == nil {
			return err
		}
		out, err = s.dependencies(tx, c.env, res)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"environment": c.env, "dependencies": out})
}
