// Package pathprobe checks whether a private service can be reached directly,
// around the connector: over IPv4, over IPv6 and from inside its private
// segment (specification §1.1 level 1, acceptance criterion T02).
//
// A probe proves only what it could observe. A family for which no address
// was tried, an attempt that could not leave the machine, a timeout without
// proof that the host answers at all - each yields "unverified", never
// "closed". Only "closed" may become evidence that raises a protection level.
//
// The attempts are TCP connections. They say nothing about a udp service: do
// not submit their result for one.
package pathprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"syscall"
	"time"
)

// Verdicts of a path.
const (
	Closed     = "closed"     // every attempt was actively refused, or filtered while the host was proven reachable
	Open       = "open"       // at least one attempt connected
	Unverified = "unverified" // nothing conclusive was observed
)

// Outcomes of one attempt.
const (
	Connected   = "connected"
	Refused     = "refused"
	TimedOut    = "timeout"
	Unreachable = "unreachable"
	Failed      = "error"
)

// Claims a probe can support, as used by the exposure model.
const (
	ClaimIPv4    = "path-closed:ipv4"
	ClaimIPv6    = "path-closed:ipv6"
	ClaimSegment = "path-closed:segment"
)

// Vantage says where the probe runs, which decides what its result proves.
const (
	// VantageOutside: a machine that is not in the service's private segment.
	// Supports the ipv4 and ipv6 claims.
	VantageOutside = "outside"
	// VantageSegment: a machine inside the private segment (a neighbour of
	// the service). Supports the segment claim.
	VantageSegment = "segment"
)

// Target is one service to probe.
type Target struct {
	Service string
	// Addresses the service's host answers on, as literal IPs. Names are not
	// resolved: what was tested must be what is written in the report.
	Addresses []string
	Port      int
	// Reference is an "ip:port" on the same host that is known to accept
	// connections (for example its SSH port as seen from this vantage). It
	// lets a timeout be read as "filtered" instead of "host down". Optional.
	Reference []string
}

// Options of a probe run.
type Options struct {
	Vantage string
	Timeout time.Duration
	// Dial is the dialer; tests replace it. The default dials TCP.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	Now  func() time.Time
}

// Attempt is one connection attempt.
type Attempt struct {
	Address string `json:"address"`
	Family  string `json:"family"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
	Millis  int64  `json:"millis"`
}

// Path is the verdict for one claim.
type Path struct {
	Claim   string `json:"claim"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// Report is the result of probing one target from one vantage.
type Report struct {
	Service   string    `json:"service"`
	Vantage   string    `json:"vantage"`
	Port      int       `json:"port"`
	At        time.Time `json:"at"`
	Attempts  []Attempt `json:"attempts"`
	Reference []Attempt `json:"reference,omitempty"`
	Paths     []Path    `json:"paths"`
}

// Evidence is what a report lets its operator submit: one entry per claim
// with a conclusive verdict. Unverified paths produce no evidence at all.
type Evidence struct {
	Subject string `json:"subject"`
	Claim   string `json:"claim"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail"`
}

// ErrTarget is returned for a target that cannot be probed as written.
var ErrTarget = errors.New("pathprobe: invalid target")

func family(a netip.Addr) string {
	if a.Is4() || a.Is4In6() {
		return "ipv4"
	}
	return "ipv6"
}

func classify(err error) (string, string) {
	if err == nil {
		return Connected, ""
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Refused, ""
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return TimedOut, ""
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EADDRNOTAVAIL), errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.EHOSTDOWN):
		return Unreachable, err.Error()
	}
	return Failed, err.Error()
}

func (o *Options) attempt(ctx context.Context, addr netip.Addr, port int) Attempt {
	target := netip.AddrPortFrom(addr, uint16(port)).String()
	start := o.Now()
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	c, err := o.Dial(cctx, "tcp", target)
	if c != nil {
		c.Close()
	}
	out, detail := classify(err)
	return Attempt{Address: addr.String(), Family: family(addr), Outcome: out, Detail: detail, Millis: o.Now().Sub(start).Milliseconds()}
}

// Probe tries every address of the target and derives a verdict per claim
// this vantage can support.
func Probe(ctx context.Context, t Target, o Options) (*Report, error) {
	if t.Service == "" || t.Port <= 0 || t.Port > 65535 || len(t.Addresses) == 0 {
		return nil, ErrTarget
	}
	if o.Vantage != VantageOutside && o.Vantage != VantageSegment {
		return nil, ErrTarget
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Dial == nil {
		o.Dial = (&net.Dialer{}).DialContext
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	var addrs []netip.Addr
	for _, raw := range t.Addresses {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, ErrTarget
		}
		addrs = append(addrs, a.Unmap())
	}
	rep := &Report{Service: t.Service, Vantage: o.Vantage, Port: t.Port, At: o.Now().UTC()}
	for _, a := range addrs {
		rep.Attempts = append(rep.Attempts, o.attempt(ctx, a, t.Port))
	}
	// Which hosts are proven to answer from here, per family.
	alive := map[string]bool{}
	for _, raw := range t.Reference {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil {
			return nil, ErrTarget
		}
		at := o.attempt(ctx, ap.Addr().Unmap(), int(ap.Port()))
		at.Address = ap.String()
		rep.Reference = append(rep.Reference, at)
		if at.Outcome == Connected {
			alive[at.Family] = true
		}
	}
	verdict := func(claim string, fam func(Attempt) bool) Path {
		var seen, refused, filtered, inconclusive int
		for _, at := range rep.Attempts {
			if !fam(at) {
				continue
			}
			seen++
			switch at.Outcome {
			case Connected:
				return Path{Claim: claim, Verdict: Open, Reason: "connected directly to " + net.JoinHostPort(at.Address, strconv.Itoa(t.Port))}
			case Refused:
				// A refusal comes from the host itself: it is there and
				// nothing listens for us on that address.
				refused++
			case TimedOut:
				if alive[at.Family] {
					filtered++
				} else {
					inconclusive++
				}
			default:
				inconclusive++
			}
		}
		switch {
		case seen == 0:
			return Path{Claim: claim, Verdict: Unverified, Reason: "no address of this kind was tried"}
		case inconclusive > 0:
			return Path{Claim: claim, Verdict: Unverified, Reason: "an attempt gave no answer and the host was not shown to be reachable from here"}
		case filtered > 0:
			return Path{Claim: claim, Verdict: Closed, Reason: "refused or filtered on every address while the host answered on its reference port"}
		default:
			return Path{Claim: claim, Verdict: Closed, Reason: "refused on every address"}
		}
	}
	if o.Vantage == VantageSegment {
		rep.Paths = []Path{verdict(ClaimSegment, func(Attempt) bool { return true })}
	} else {
		rep.Paths = []Path{
			verdict(ClaimIPv4, func(a Attempt) bool { return a.Family == "ipv4" }),
			verdict(ClaimIPv6, func(a Attempt) bool { return a.Family == "ipv6" }),
		}
	}
	return rep, nil
}

// Evidence lists what the report proves. An unverified path proves nothing
// and is left out: it must not be turned into a protection mark by anyone
// reading the report quickly.
func (r *Report) Evidence() []Evidence {
	var out []Evidence
	for _, p := range r.Paths {
		if p.Verdict == Unverified {
			continue
		}
		out = append(out, Evidence{Subject: r.Service, Claim: p.Claim, Passed: p.Verdict == Closed, Detail: p.Reason})
	}
	return out
}

// HostAddresses returns the non-loopback unicast addresses of this machine,
// link-local ones excluded (they need a zone and are not routable). It is
// what a self-check on the service's own host can try.
func HostAddresses() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			out = append(out, ip.String())
		}
	}
	sort.Strings(out)
	return out, nil
}
