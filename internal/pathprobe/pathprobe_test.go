package pathprobe

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

type fakeConn struct{ net.Conn }

func (fakeConn) Close() error { return nil }

// world maps "ip:port" to what a dial there does.
type world map[string]error

var errOpen = errors.New("open")

func (w world) dial(ctx context.Context, _, address string) (net.Conn, error) {
	err, ok := w[address]
	switch {
	case !ok:
		<-ctx.Done()
		return nil, ctx.Err()
	case err == errOpen:
		return fakeConn{}, nil
	}
	return nil, &net.OpError{Op: "dial", Err: err}
}

func verdicts(r *Report) map[string]string {
	out := map[string]string{}
	for _, p := range r.Paths {
		out[p.Claim] = p.Verdict
	}
	return out
}

func TestVerdicts(t *testing.T) {
	refused := syscall.ECONNREFUSED
	cases := []struct {
		name    string
		w       world
		target  Target
		vantage string
		want    map[string]string
	}{
		{"refused on both families", world{"10.0.4.12:5432": refused, "[2001:db8::12]:5432": refused},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "2001:db8::12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Closed, ClaimIPv6: Closed}},
		{"open over IPv6 only", world{"10.0.4.12:5432": refused, "[2001:db8::12]:5432": errOpen},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "2001:db8::12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Closed, ClaimIPv6: Open}},
		{"a family nobody tried is not closed", world{"10.0.4.12:5432": refused},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Closed, ClaimIPv6: Unverified}},
		{"silence proves nothing", world{},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Unverified, ClaimIPv6: Unverified}},
		{"silence while the host answers elsewhere is a filter", world{"10.0.4.12:22": errOpen},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12"}, Reference: []string{"10.0.4.12:22"}}, VantageOutside,
			map[string]string{ClaimIPv4: Closed, ClaimIPv6: Unverified}},
		{"a reference of one family says nothing about the other", world{"10.0.4.12:22": errOpen, "10.0.4.12:5432": refused},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "2001:db8::12"}, Reference: []string{"10.0.4.12:22"}}, VantageOutside,
			map[string]string{ClaimIPv4: Closed, ClaimIPv6: Unverified}},
		{"no route is not a closed path", world{"10.0.4.12:5432": syscall.ENETUNREACH},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Unverified, ClaimIPv6: Unverified}},
		{"one open address among closed ones", world{"10.0.4.12:5432": refused, "10.0.9.12:5432": errOpen},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "10.0.9.12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Open, ClaimIPv6: Unverified}},
		{"one silent address among closed ones", world{"10.0.4.12:5432": refused},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "10.0.9.12"}}, VantageOutside,
			map[string]string{ClaimIPv4: Unverified, ClaimIPv6: Unverified}},
		{"from inside the segment", world{"10.0.4.12:5432": refused, "[fd00::12]:5432": refused},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12", "fd00::12"}}, VantageSegment,
			map[string]string{ClaimSegment: Closed}},
		{"a neighbour gets in", world{"10.0.4.12:5432": errOpen},
			Target{Service: "db", Port: 5432, Addresses: []string{"10.0.4.12"}}, VantageSegment,
			map[string]string{ClaimSegment: Open}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := Probe(context.Background(), c.target, Options{Vantage: c.vantage, Timeout: 20 * time.Millisecond, Dial: c.w.dial})
			if err != nil {
				t.Fatal(err)
			}
			got := verdicts(r)
			for claim, want := range c.want {
				if got[claim] != want {
					t.Errorf("%s: %s, want %s (%+v)", claim, got[claim], want, r.Paths)
				}
			}
			if len(got) != len(c.want) {
				t.Errorf("claims: %v", got)
			}
			for _, e := range r.Evidence() {
				if c.want[e.Claim] == Unverified {
					t.Errorf("evidence produced for an unverified path: %+v", e)
				}
				if e.Passed != (c.want[e.Claim] == Closed) {
					t.Errorf("evidence %+v for verdict %s", e, c.want[e.Claim])
				}
			}
		})
	}
}

func TestTargetsAreTakenLiterally(t *testing.T) {
	for _, bad := range []Target{
		{Service: "db", Port: 5432},
		{Service: "db", Port: 0, Addresses: []string{"10.0.0.1"}},
		{Service: "", Port: 1, Addresses: []string{"10.0.0.1"}},
		{Service: "db", Port: 5432, Addresses: []string{"db.internal"}}, // names are not resolved
		{Service: "db", Port: 5432, Addresses: []string{"10.0.0.1"}, Reference: []string{"10.0.0.1"}},
	} {
		if _, err := Probe(context.Background(), bad, Options{Vantage: VantageOutside}); !errors.Is(err, ErrTarget) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, err := Probe(context.Background(), Target{Service: "db", Port: 1, Addresses: []string{"10.0.0.1"}}, Options{Vantage: "moon"}); !errors.Is(err, ErrTarget) {
		t.Errorf("unknown vantage: %v", err)
	}
}

// Against real sockets: a listener bound to loopback is not reachable on the
// machine's other addresses; one bound to every address is.
func TestRealSockets(t *testing.T) {
	addrs, err := HostAddresses()
	if err != nil || len(addrs) == 0 {
		t.Skip("this machine has no address besides loopback")
	}
	private, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer private.Close()
	exposed, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer exposed.Close()
	go func() {
		for {
			c, err := exposed.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := func(l net.Listener) int {
		_, p, _ := net.SplitHostPort(l.Addr().String())
		n, _ := strconv.Atoi(p)
		return n
	}
	r, err := Probe(context.Background(), Target{Service: "private", Port: port(private), Addresses: addrs}, Options{Vantage: VantageSegment, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdicts(r)[ClaimSegment]; v != Closed {
		t.Errorf("loopback-only listener: %s %+v", v, r.Attempts)
	}
	r, err = Probe(context.Background(), Target{Service: "exposed", Port: port(exposed), Addresses: addrs}, Options{Vantage: VantageSegment, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if v := verdicts(r)[ClaimSegment]; v != Open {
		t.Errorf("listener on every address: %s %+v", v, r.Attempts)
	}
}
