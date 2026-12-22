// Package lab runs a complete STIT installation on the loopback interface:
// control plane with its independent signer, relays in two zones, real
// connector processes, and stand-in destinations that count what reaches
// them. The acceptance tests and the stit-lab command are both built on it,
// so what is demonstrated is what is tested.
package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/relay"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/tunnel"
)

const (
	Tenant      = "workshop"
	Environment = "production"
	Site        = "belgrade-dc"
	TrustDomain = "stit.test"
)

// Options configure a lab.
type Options struct {
	// Dir holds certificates, configuration and state. Required.
	Dir string
	// Store defaults to an in-memory store.
	Store store.Store
	// Zones are the relay zones; default two.
	Zones []string
	// Log receives component logs; default discards.
	Log *slog.Logger
	// LeaseTTL shortens the lease of critical services so that tests of
	// its expiry do not take a minute each. Zero keeps the product default.
	LeaseTTL time.Duration
	// Edit may change the policy source before it is released.
	Edit func(source string) string
	// seed makes the platform keys; two labs with the same one are the same
	// installation. Default 11.
	seed byte
	// RelaySetupTimeout bounds handshakes and connector answers at the
	// relays (zero keeps the product default).
	RelaySetupTimeout time.Duration
	// RelayCapacity makes the relays divide this many bytes per second.
	RelayCapacity int64
}

// Dest is a stand-in for a private service. It echoes what it receives and
// counts every connection that reaches it.
type Dest struct {
	Addr     string
	Accepted atomic.Int64
	Bytes    atomic.Int64
	ln       net.Listener
}

func newDest() (*Dest, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &Dest{Addr: ln.Addr().String(), ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.Accepted.Add(1)
			go func() {
				defer c.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Read(buf)
					d.Bytes.Add(int64(n))
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						// The peer finished sending: finish ours too.
						if tc, ok := c.(*net.TCPConn); ok {
							tc.CloseWrite()
						}
						return
					}
				}
			}()
		}
	}()
	return d, nil
}

// Node is one relay with its two listeners.
type Node struct {
	Relay      *relay.Relay
	TunnelAddr string
	ClientAddr string
	tunnelLn   net.Listener
	clientLn   net.Listener
}

// Stop closes both listeners and drops every connector (a zone outage).
func (n *Node) Stop() {
	n.tunnelLn.Close()
	n.clientLn.Close()
	n.Relay.Close()
}

// Proc is a running connector or agent process.
type Proc struct {
	Name string
	Cmd  *exec.Cmd
	Log  string
	done chan struct{}
}

// Stop terminates the process.
func (p *Proc) Stop() {
	if p.Cmd.Process != nil {
		p.Cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(8 * time.Second):
			p.Cmd.Process.Kill()
			<-p.done
		}
	}
}

// Kill ends the process without warning.
func (p *Proc) Kill() {
	if p.Cmd.Process != nil {
		p.Cmd.Process.Kill()
		<-p.done
	}
}

// Lab is a running installation.
type Lab struct {
	H            *control.Harness
	CA           *identity.CA
	Dir          string
	Source       []byte
	ControlAddr  string
	Relays       []*Node
	Dests        map[string]*Dest
	setupTimeout time.Duration
	capacity     int64
	Log          *slog.Logger

	mu      sync.Mutex
	procs   []*Proc
	closers []func()
	ticker  context.CancelFunc
	opts    Options
	control *http.Server
	leaf    *identity.Leaf
	tamper  atomic.Pointer[Tamper]
}

// Tamper rewrites what the control plane answers to an instance's sync: it
// stands for a distribution channel or cache that an attacker controls.
type Tamper func(instance string, response []byte) []byte

// SetTamper installs or (with nil) removes the rewriting of sync answers.
func (l *Lab) SetTamper(t Tamper) {
	if t == nil {
		l.tamper.Store(nil)
		return
	}
	l.tamper.Store(&t)
}

// harness returns the control plane currently in service.
func (l *Lab) harness() *control.Harness {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.H
}

type capture struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capture) WriteHeader(s int)           { c.status = s }
func (c *capture) Write(b []byte) (int, error) { return c.body.Write(b) }
func (c *capture) Flush()                      {}

// instanceHandler is the instance API of the current control plane, with the
// tamper hook in front of sync answers.
func (l *Lab) instanceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := l.harness().Server.InstanceHandler()
		if r.URL.Path != "/agent/v1/sync" {
			h.ServeHTTP(w, r)
			return
		}
		name := ""
		if r.TLS != nil {
			if id, err := identity.PeerID(*r.TLS, TrustDomain); err == nil {
				name = id.Name
			}
		}
		c := &capture{ResponseWriter: w, status: http.StatusOK}
		h.ServeHTTP(c, r)
		body := c.body.Bytes()
		// Read after the answer exists: a sync may have been waiting in its
		// long poll since before the hook was installed.
		if t := l.tamper.Load(); t != nil && c.status == http.StatusOK {
			body = (*t)(name, body)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(c.status)
		w.Write(body)
	})
}

// configure applies what every control plane of this lab shares.
func (l *Lab) configure(h *control.Harness) {
	h.Real = true
	h.Server.Log = l.Log
	if l.opts.LeaseTTL > 0 {
		h.Server.Config.LeaseTTL = l.opts.LeaseTTL
	}
	// Instance API over mutual TLS: the identity is the certificate.
	h.Server.Peer = func(r *http.Request) (identity.ID, error) {
		if r.TLS == nil {
			return identity.ID{}, errors.New("no TLS")
		}
		return identity.PeerID(*r.TLS, TrustDomain)
	}
	var relays []string
	for _, n := range l.Relays {
		relays = append(relays, n.ClientAddr)
	}
	h.Server.Config.Relays = relays
}

// StartControl (re)opens the instance API on its address.
func (l *Lab) StartControl() error {
	addr := l.ControlAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var ln net.Listener
	var err error
	// The port was ours a moment ago; give the kernel a moment to release it.
	for i := 0; i < 50; i++ {
		if ln, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	l.ControlAddr = ln.Addr().String()
	srv := &http.Server{Handler: l.instanceHandler(), TLSConfig: identity.ServerTLS(l.leaf.TLS, l.CA.Pool(), true, "h2", "http/1.1"), ReadHeaderTimeout: 10 * time.Second,
		ErrorLog: slog.NewLogLogger(l.Log.Handler(), slog.LevelDebug)}
	l.mu.Lock()
	l.control = srv
	l.mu.Unlock()
	go srv.ServeTLS(ln, "", "")
	return nil
}

// StopControl makes the control plane unreachable for instances: listener
// closed, open connections cut.
func (l *Lab) StopControl() {
	l.mu.Lock()
	srv := l.control
	l.control = nil
	l.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
}

// RestoreControl replaces the control plane with one running on st - a
// database restored from a backup - with the same keys and address.
func (l *Lab) RestoreControl(st store.Store) error {
	l.StopControl()
	h := control.NewHarness(st, time.Now())
	l.configure(h)
	l.mu.Lock()
	l.H = h
	l.mu.Unlock()
	return l.StartControl()
}

// Peer calls the instance API with the certificate of id, as a workload or
// an instance would.
func (l *Lab) Peer(id identity.ID, method, path string, body any, header map[string]string) control.Result {
	leaf, err := l.CA.Issue(id, time.Hour)
	if err != nil {
		return control.Result{Status: 0, Raw: []byte(err.Error())}
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "https://"+l.ControlAddr+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{TLSClientConfig: identity.ClientTLS(&leaf.TLS, l.CA.Pool(), TrustDomain, identity.RoleControl, "")}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return control.Result{Status: 0, Raw: []byte(err.Error())}
	}
	defer resp.Body.Close()
	out := control.Result{Status: resp.StatusCode, Header: resp.Header}
	out.Raw, _ = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	json.Unmarshal(out.Raw, &out.Body)
	return out
}

var destLine = regexp.MustCompile(`(?m)^(\s*destination:\s*)\S+$`)
var nameLine = regexp.MustCompile(`metadata:\s*\{[^}]*name:\s*([a-z0-9-]+)`)

// rewrite points every service of the example at a loopback stand-in.
func (l *Lab) rewrite(src string) (string, error) {
	docs := strings.Split(src, "\n---\n")
	for i, doc := range docs {
		if !strings.Contains(doc, "kind: Service") || !destLine.MatchString(doc) {
			continue
		}
		m := nameLine.FindStringSubmatch(doc)
		if m == nil {
			return "", errors.New("lab: service without a name")
		}
		d, err := newDest()
		if err != nil {
			return "", err
		}
		l.Dests[m[1]] = d
		l.closers = append(l.closers, func() { d.ln.Close() })
		docs[i] = destLine.ReplaceAllString(doc, "${1}"+d.Addr)
	}
	return strings.Join(docs, "\n---\n"), nil
}

// New starts the control plane, the relays and the destinations, and
// releases the Workshop policy. Connectors are started separately.
func New(o Options) (*Lab, error) {
	if o.Dir == "" {
		return nil, errors.New("lab: Dir is required")
	}
	if o.Store == nil {
		o.Store = store.NewMemory()
	}
	if o.seed == 0 {
		o.seed = 11
	}
	if len(o.Zones) == 0 {
		o.Zones = []string{"zone-a", "zone-b"}
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	l := &Lab{Dir: o.Dir, Dests: map[string]*Dest{}, Log: o.Log, setupTimeout: o.RelaySetupTimeout, capacity: o.RelayCapacity}
	ok := false
	defer func() {
		if !ok {
			l.Close()
		}
	}()
	l.opts = o
	h := control.NewInstallation(o.Store, time.Now(), o.seed)
	l.H = h
	ca, err := identity.NewCA(TrustDomain, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	l.CA = ca
	l.configure(h)
	if l.leaf, err = ca.Issue(identity.Control(TrustDomain), 12*time.Hour, "control.stit.internal", "127.0.0.1"); err != nil {
		return nil, err
	}
	if err := l.StartControl(); err != nil {
		return nil, err
	}
	l.closers = append(l.closers, l.StopControl)

	var relayAddrs []string
	for _, zone := range o.Zones {
		n, err := l.startRelay(zone, "", "")
		if err != nil {
			return nil, err
		}
		l.Relays = append(l.Relays, n)
		relayAddrs = append(relayAddrs, n.ClientAddr)
	}
	h.Server.Config.Relays = relayAddrs

	src, err := l.rewrite(string(examples.Workshop("target")))
	if err != nil {
		return nil, err
	}
	if o.Edit != nil {
		src = o.Edit(src)
	}
	l.Source = []byte(src)
	for _, u := range []string{"olga", "vera", "oto", "ana", "hana", "mila", "dual", "sava"} {
		if r := h.RegisterDevice(u); r.Status >= 300 {
			return nil, fmt.Errorf("lab: register device of %s: %d %s", u, r.Status, r.Raw)
		}
	}
	if _, r := h.Release(l.Source); r.Status != http.StatusAccepted {
		return nil, fmt.Errorf("lab: release: %d %s", r.Status, r.Raw)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.ticker = cancel
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				l.harness().Server.Tick(ctx, Tenant, Environment)
			}
		}
	}()
	ok = true
	return l, nil
}

// startRelay starts a relay of a zone. With addresses given it listens on
// them again (a zone coming back).
func (l *Lab) startRelay(zone, tunnelAddr, clientAddr string) (*Node, error) {
	leaf, err := l.CA.Issue(identity.Relay(TrustDomain, zone), 12*time.Hour, "relay.stit.internal", "127.0.0.1")
	if err != nil {
		return nil, err
	}
	if tunnelAddr == "" {
		tunnelAddr, clientAddr = "127.0.0.1:0", "127.0.0.1:0"
	}
	tln, err := net.Listen("tcp", tunnelAddr)
	if err != nil {
		return nil, err
	}
	raw, err := net.Listen("tcp", clientAddr)
	if err != nil {
		tln.Close()
		return nil, err
	}
	gk, err := l.H.Trust.GrantKeys()
	if err != nil {
		return nil, err
	}
	r := &relay.Relay{TrustDomain: TrustDomain, Zone: zone, Cert: leaf.TLS, Pool: l.CA.Pool(), GrantKeys: gk, HelloInterval: 300 * time.Millisecond, SetupTimeout: l.setupTimeout, Capacity: l.capacity, Log: l.Log.With("relay", zone)}
	n := &Node{Relay: r, TunnelAddr: tln.Addr().String(), ClientAddr: raw.Addr().String(), tunnelLn: tln}
	n.clientLn = tlsListener(raw, r)
	go r.ServeTunnel(tln)
	go r.ServeClients(n.clientLn)
	l.closers = append(l.closers, n.Stop)
	return n, nil
}

// RestartRelay brings a stopped relay back on the same addresses.
func (l *Lab) RestartRelay(i int) error {
	old := l.Relays[i]
	n, err := l.startRelay(old.Relay.Zone, old.TunnelAddr, old.ClientAddr)
	if err != nil {
		return err
	}
	l.Relays[i] = n
	return nil
}

// Close stops everything the lab started.
func (l *Lab) Close() {
	l.mu.Lock()
	procs, closers := l.procs, l.closers
	l.procs, l.closers = nil, nil
	l.mu.Unlock()
	if l.ticker != nil {
		l.ticker()
	}
	for _, p := range procs {
		p.Stop()
	}
	for i := len(closers) - 1; i >= 0; i-- {
		closers[i]()
	}
}

// Bin locates a binary of the Rust workspace: STIT_<NAME>_BIN, otherwise the
// most recent of the release and debug builds.
func Bin(name string) (string, error) {
	env := "STIT_" + strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(name, "stit-"), "-", "_")) + "_BIN"
	if p := os.Getenv(env); p != "" {
		return p, nil
	}
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	// The newest build wins, so a rebuild in either profile is picked up.
	best, newest := "", time.Time{}
	for _, profile := range []string{"release", "debug"} {
		p := filepath.Join(root, "agent", "target", profile, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.ModTime().After(newest) {
			best, newest = p, st.ModTime()
		}
	}
	if best != "" {
		return best, nil
	}
	return "", fmt.Errorf("lab: %s is not built (run `cargo build` in agent/ or set %s)", name, env)
}

// trustConfig is the pinned key set in the form the Rust side reads.
func (l *Lab) trustConfig() map[string]any {
	t := l.H.Trust
	issuers := map[string]any{}
	for kid, pub := range t.Grant {
		issuers[kid] = map[string]any{"issuer": t.Issuer, "publicKey": pub}
	}
	return map[string]any{
		"grantIssuers":      issuers,
		"bundleSigners":     map[string]any{"threshold": t.BundleThreshold, "keys": t.Bundle},
		"revocationSigners": map[string]any{"threshold": 1, "keys": t.Revocation},
		"leaseKeys":         t.Lease,
	}
}

// ConnectorOptions adjust one connector.
type ConnectorOptions struct {
	// Relays overrides the relay tunnel addresses.
	Relays []string
	// Tenant and Site override the identity in the certificate.
	Tenant, Site string
	// Config may change the configuration before it is written.
	Config func(map[string]any)
}

// StartConnector launches a real connector process.
func (l *Lab) StartConnector(name string, o ConnectorOptions) (*Proc, error) {
	bin, err := Bin("stit-connector")
	if err != nil {
		return nil, err
	}
	if o.Tenant == "" {
		o.Tenant = Tenant
	}
	if o.Site == "" {
		o.Site = Site
	}
	dir := filepath.Join(l.Dir, "connector-"+o.Tenant+"-"+name)
	leaf, err := l.CA.Issue(identity.Connector(TrustDomain, o.Tenant, Environment, o.Site, name), 12*time.Hour)
	if err != nil {
		return nil, err
	}
	cert, key, ca, err := leaf.WriteFiles(dir, "connector", l.CA.CertPEM())
	if err != nil {
		return nil, err
	}
	if o.Relays == nil {
		for _, n := range l.Relays {
			o.Relays = append(o.Relays, n.TunnelAddr)
		}
	}
	var relays []map[string]any
	for _, a := range o.Relays {
		relays = append(relays, map[string]any{"address": a, "serverName": "relay.stit.internal"})
	}
	cfg := map[string]any{
		"instance": name, "tenant": o.Tenant, "environment": Environment, "site": o.Site, "trustDomain": TrustDomain,
		"relays":  relays,
		"control": map[string]any{"url": "https://" + l.ControlAddr, "serverName": "control.stit.internal"},
		"tls":     map[string]any{"cert": cert, "key": key, "ca": ca},
		"trust":   l.trustConfig(), "stateDir": filepath.Join(dir, "state"), "targets": []string{"site:" + o.Site},
		"syncWaitSeconds": 5, "proofMaxAgeSeconds": 30,
		"tuning": map[string]any{"enforceIntervalMillis": 100, "syncMinIntervalMillis": 100, "redialMinMillis": 200, "redialMaxMillis": 1000, "shutdownGraceSeconds": 1},
	}
	if o.Config != nil {
		o.Config(cfg)
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	path := filepath.Join(dir, "connector.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return l.spawn(name, bin, dir, "--config", path)
}

func (l *Lab) spawn(name, bin, dir string, args ...string) (*Proc, error) {
	logPath := filepath.Join(dir, "log.jsonl")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.Env = append(os.Environ(), "STIT_LOG_LEVEL=debug")
	if err := cmd.Start(); err != nil {
		lf.Close()
		return nil, err
	}
	p := &Proc{Name: name, Cmd: cmd, Log: logPath, done: make(chan struct{})}
	go func() { cmd.Wait(); lf.Close(); close(p.done) }()
	l.mu.Lock()
	l.procs = append(l.procs, p)
	l.mu.Unlock()
	return p, nil
}

// Available counts, per relay, the connectors that report service available.
func (l *Lab) Available(service string) []int {
	out := make([]int, len(l.Relays))
	for i, n := range l.Relays {
		for _, c := range n.Relay.Connectors() {
			if c.Hello == nil {
				continue
			}
			for _, s := range c.Hello.Services {
				if s.Name == service && s.Available {
					out[i]++
				}
			}
		}
	}
	return out
}

// Wait polls cond until it holds or the timeout passes.
func Wait(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// WaitAvailable waits until every running relay has at least n connectors
// that can reach service.
func (l *Lab) WaitAvailable(service string, n int, timeout time.Duration) error {
	if Wait(timeout, func() bool {
		for _, got := range l.Available(service) {
			if got < n {
				return false
			}
		}
		return true
	}) {
		return nil
	}
	return fmt.Errorf("lab: %s not available on every relay: %v", service, l.Available(service))
}

// Session is an open access session of a user.
type Session struct {
	ID       string
	Grant    string
	Audience string
	Key      ed25519.PrivateKey
	Result   control.Result
}

// Open asks the control plane for a session on a private service.
func (l *Lab) Open(user, service, purpose string) (*Session, error) {
	r := l.H.Do(user, "POST", "/v1/sessions", map[string]string{"service": service, "purpose": purpose}, l.H.WithProof(user))
	s := &Session{Result: r, Key: l.H.Devices[user]}
	if r.Status != http.StatusCreated {
		return s, fmt.Errorf("lab: session refused: %d %s", r.Status, r.Code())
	}
	s.Grant, _ = r.Body["grant"].(string)
	s.Audience, _ = r.Body["audience"].(string)
	if sess, ok := r.Body["session"].(map[string]any); ok {
		s.ID, _ = sess["id"].(string)
	}
	return s, nil
}

// Dialer returns a tunnel dialer for relay i.
func (l *Lab) Dialer(i int) *tunnel.Dialer {
	return &tunnel.Dialer{Relay: l.Relays[i].ClientAddr, Pool: l.CA.Pool(), TrustDomain: TrustDomain, Timeout: 10 * time.Second}
}

// Dial opens a flow of the session through relay i.
func (l *Lab) Dial(i int, service string, s *Session) (*tunnel.Conn, error) {
	return l.Dialer(i).Dial(context.Background(), service, s.Grant, s.Audience, s.Key)
}

// Pool returns a client that fails over between the lab's zones.
func (l *Lab) Pool() *tunnel.Pool {
	p := &tunnel.Pool{Attempt: 2 * time.Second}
	for i := range l.Relays {
		p.Dialers = append(p.Dialers, l.Dialer(i))
	}
	return p
}
