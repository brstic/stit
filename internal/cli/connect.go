package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/tunnel"
)

// exitSessionEnded is the exit code of `stit connect` when the session was
// revoked or expired, as opposed to the user ending it.
const exitSessionEnded = 3

// localAddr turns the value of -L into a listen address. A bare port
// listens on loopback: forwarding a private service to the whole network is
// never the default.
func localAddr(v string) (string, error) {
	if v == "" {
		return "", usagef("-L [ADDRESS:]PORT is required")
	}
	if p, err := strconv.Atoi(v); err == nil {
		if p < 0 || p > 65535 {
			return "", usagef("-L: %d is not a port", p)
		}
		return net.JoinHostPort("127.0.0.1", v), nil
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return "", usagef("-L: %q is neither PORT nor ADDRESS:PORT", v)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 0 || p > 65535 {
		return "", usagef("-L: %q is not a port", port)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// forwarder carries local connections through relays for one session.
type forwarder struct {
	e        *Env
	service  string
	grant    string
	audience string
	key      ed25519.PrivateKey
	relays   []*tunnel.Dialer

	next  atomic.Uint64
	flows atomic.Int64
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// ended receives the reason the session cannot carry new flows.
	ended chan string
}

// newForwarder makes the forwarder of a session the control plane has just
// answered with. Without relays it uses the ones named in the answer.
func newForwarder(e *Env, s *session, service string, key ed25519.PrivateKey, pool *x509.CertPool, answer map[string]any, relays []string) *forwarder {
	if len(relays) == 0 {
		relays = strs(answer, "relays")
	}
	var dialers []*tunnel.Dialer
	for _, r := range relays {
		dialers = append(dialers, &tunnel.Dialer{Relay: r, Pool: pool, TrustDomain: s.profile.TrustDomain, Timeout: 15 * time.Second})
	}
	return &forwarder{e: e, service: service, grant: str(answer, "grant"), audience: str(answer, "audience"), key: key,
		relays: dialers, conns: map[net.Conn]struct{}{}, ended: make(chan string, 1)}
}

// relayPool is the deployment CA, the only one a relay is believed under.
func (s *session) relayPool() (*x509.CertPool, error) {
	if s.profile.CA == "" || s.profile.TrustDomain == "" {
		return nil, errors.New("the deployment CA is not known, so relays cannot be authenticated; run `stit login --trust trust.json` (or --ca)")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(s.profile.CA)) {
		return nil, errors.New("the remembered CA certificate is not valid PEM")
	}
	return pool, nil
}

func (f *forwarder) track(c net.Conn, add bool) {
	f.mu.Lock()
	if add {
		f.conns[c] = struct{}{}
	} else {
		delete(f.conns, c)
	}
	f.mu.Unlock()
}

func (f *forwarder) closeAll() {
	f.mu.Lock()
	for c := range f.conns {
		c.Close()
	}
	f.mu.Unlock()
}

func (f *forwarder) end(reason string) {
	select {
	case f.ended <- reason:
	default:
	}
}

// dial opens a flow through the first relay that answers. A refusal by the
// connector is final for this flow: another relay reaches the same
// connectors.
func (f *forwarder) dial(ctx context.Context) (*tunnel.Conn, error) {
	start := int(f.next.Add(1))
	var last error
	for i := range f.relays {
		c, err := f.relays[(start+i)%len(f.relays)].Dial(ctx, f.service, f.grant, f.audience, f.key)
		if err == nil {
			return c, nil
		}
		last = err
		var ref *tunnel.Refused
		if errors.As(err, &ref) && ref.Reason != "relay_no_connector" && ref.Reason != "relay_overloaded" {
			return nil, err
		}
	}
	return nil, last
}

// failed says why there is no flow.
func (f *forwarder) failed(err error) {
	var ref *tunnel.Refused
	if !errors.As(err, &ref) {
		f.e.errf("flow failed: %v\n", err)
		return
	}
	f.e.errf("flow refused: %s (%d)\n", ref.Reason, ref.Status)
	// The grant itself is no longer accepted: nothing this session can still
	// do.
	if ref.Status == http.StatusForbidden {
		f.end("the grant was refused: " + ref.Reason)
	}
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

func (f *forwarder) serve(ctx context.Context, local net.Conn) {
	defer local.Close()
	f.track(local, true)
	defer f.track(local, false)
	up, err := f.dial(ctx)
	if err != nil {
		f.failed(err)
		return
	}
	defer up.Close()
	f.track(up, true)
	defer f.track(up, false)
	n := f.flows.Add(1)
	f.e.errf("flow %d open (%s)\n", n, up.Flow)
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(up, local)
		up.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		io.Copy(local, up)
		if tc, ok := local.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	f.e.errf("flow %d closed\n", n)
}

func connect(e *Env, args []string) error {
	fs := e.flagSet("connect", "connect SERVICE -L [ADDRESS:]PORT [--udp] [--purpose TEXT] [--relay HOST:PORT]")
	var u userFlags
	u.register(e, fs)
	local := fs.String("L", "", "local port (or address:port) to forward to the service")
	udp := fs.Bool("udp", false, "forward a UDP port, for a service with protocol udp")
	purpose := fs.String("purpose", "", "purpose of the access, as the policy names it (for example maintenance)")
	var relays list
	fs.Var(&relays, "relay", "relay to use instead of the ones the control plane names (repeatable)")
	watch := fs.Duration("watch", 2*time.Second, "how often to check that the session is still valid (0: never)")
	keep := fs.Bool("keep-session", false, "do not end the session at the control plane when the forwarder stops")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	service := pos[0]
	addr, err := localAddr(*local)
	if err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	pool, err := s.relayPool()
	if err != nil {
		return err
	}
	key, err := s.deviceKey()
	if err != nil {
		return err
	}
	// The local port first: a session is not opened for a forwarder that
	// cannot listen.
	var ln net.Listener
	var pc *net.UDPConn
	var at net.Addr
	var closer io.Closer
	if *udp {
		to, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}
		if pc, err = net.ListenUDP("udp", to); err != nil {
			return err
		}
		at, closer = pc.LocalAddr(), pc
	} else {
		if ln, err = net.Listen("tcp", addr); err != nil {
			return err
		}
		at, closer = ln.Addr(), ln
	}
	defer closer.Close()

	var out map[string]any
	if _, _, err := s.call(http.MethodPost, "/v1/sessions", map[string]string{"service": service, "purpose": *purpose}, true, &out); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status != http.StatusUnauthorized && ae.Body != nil {
			return fmt.Errorf("access to %s was denied: %s (stage %v)", service, ae.Code, ae.Body["stage"])
		}
		return err
	}
	sess := obj(out, "session")
	id := str(sess, "id")
	leave := func() error {
		_, _, err := s.call(http.MethodPost, "/v1/sessions/"+url.PathEscape(id)+"/revoke", map[string]string{"reason": "client disconnected"}, false, nil)
		return err
	}
	// One side sending a stream and the other expecting datagrams would only
	// make noise.
	if is := str(out, "protocol") == policy.ProtocolUDP; is != *udp {
		leave()
		if is {
			return usagef("%s is reached over UDP: add --udp", service)
		}
		return usagef("%s is not reached over UDP: leave out --udp", service)
	}
	f := newForwarder(e, s, service, key, pool, out, relays)
	if len(f.relays) == 0 {
		return errors.New("the control plane named no relay; pass --relay HOST:PORT")
	}
	expires, _ := time.Parse(time.RFC3339Nano, str(out, "expiresAt"))
	if host, _, _ := net.SplitHostPort(at.String()); !net.ParseIP(host).IsLoopback() {
		e.errf("warning: %s is not a loopback address; everybody who can reach it uses your session\n", at)
	}
	e.errf("session %s for %s, valid until %s\n", id, service, expires.Local().Format("15:04:05"))
	// One line on standard output, for scripts that wait for the port.
	e.outf("forwarding %s -> %s\n", at, service)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *udp {
		go (&datagrams{f: f, pc: pc, quiet: udpQuiet}).serve(ctx)
	} else {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go f.serve(ctx, c)
			}
		}()
	}
	// The connector cuts the flows of a revoked or expired session by
	// itself; the watch only makes the forwarder notice without waiting for
	// the next connection.
	if *watch > 0 {
		go func() {
			t := time.NewTicker(*watch)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				var list map[string]any
				if _, _, err := s.call(http.MethodGet, "/v1/sessions", nil, false, &list); err != nil {
					continue // the control plane being away ends nothing
				}
				for _, x := range arr(list, "sessions") {
					if str(x, "id") == id && str(x, "state") == "revoked" {
						f.end("the session was revoked")
						return
					}
				}
			}
		}()
	}
	var expired <-chan time.Time
	if !expires.IsZero() {
		timer := time.NewTimer(expires.Sub(e.Now()))
		defer timer.Stop()
		expired = timer.C
	}
	var reason string
	select {
	case <-ctx.Done():
	case reason = <-f.ended:
	case <-expired:
		reason = "the session expired"
	}
	closer.Close()
	f.closeAll()
	if reason != "" {
		return &exitError{code: exitSessionEnded, msg: "forwarder stopped: " + reason + " (" + strings.TrimSpace(id) + ")"}
	}
	if !*keep {
		// Ending our own session is allowed to every user; what was
		// granted does not outlive its use.
		if err := leave(); err != nil {
			e.errf("the session could not be ended at the control plane: %v\n", err)
		} else {
			e.errf("session %s ended\n", id)
		}
	}
	return nil
}
