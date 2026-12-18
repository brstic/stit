// Package run wires the libraries into long-running processes. Every service
// binary under cmd/ is a flag parser around one function of this package, so
// that what a binary does can be started from a test as well.
//
// Shared here: JSON logging, signal handling, graceful shutdown of a group of
// listeners and loops, certificates that are re-read from their files when
// they are rotated, the health listener, and opening a store from
// configuration.
package run

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/store"
)

// Version is reported to the control plane by the Go enforcement points and
// printed by --version. Release builds set it with -ldflags.
var Version = "0.1.0"

// Logger returns a JSON logger on w for one service. An unknown level is an
// error rather than a silent default.
func Logger(w io.Writer, level, service string) (*slog.Logger, error) {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "", "info":
		l = slog.LevelInfo
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		return nil, fmt.Errorf("unknown log level %q (debug, info, warn, error)", level)
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: l})).With("service", service), nil
}

// SignalContext returns a context that ends on SIGINT or SIGTERM.
func SignalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// ---- process group ---------------------------------------------------------

// Group runs the listeners and loops of one process. When the context ends,
// or when any member fails, everything is stopped: HTTP servers finish the
// requests in flight within the grace period, loops see their context end.
type Group struct {
	Log *slog.Logger
	// Grace bounds the shutdown of HTTP servers (default 10s).
	Grace time.Duration

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	err     error
	servers []*http.Server
	closers []func()
}

// NewGroup creates a group bound to ctx.
func NewGroup(ctx context.Context, log *slog.Logger) *Group {
	g := &Group{Log: log}
	g.ctx, g.cancel = context.WithCancel(ctx)
	return g
}

// Context ends when the group is stopping.
func (g *Group) Context() context.Context { return g.ctx }

func (g *Group) fail(name string, err error) {
	g.mu.Lock()
	if g.err == nil {
		g.err = fmt.Errorf("%s: %w", name, err)
	}
	g.mu.Unlock()
	g.cancel()
}

// Go runs fn until it returns. An error other than the context ending stops
// the whole group.
func (g *Group) Go(name string, fn func(ctx context.Context) error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		if err := fn(g.ctx); err != nil && g.ctx.Err() == nil {
			g.fail(name, err)
		}
	}()
}

// Serve runs an HTTP server on ln. With srv.TLSConfig set the listener is
// served with TLS.
func (g *Group) Serve(name string, srv *http.Server, ln net.Listener) {
	if srv.ErrorLog == nil {
		srv.ErrorLog = slog.NewLogLogger(g.Log.With("listener", name).Handler(), slog.LevelDebug)
	}
	if srv.ReadHeaderTimeout == 0 {
		srv.ReadHeaderTimeout = 10 * time.Second
	}
	g.mu.Lock()
	g.servers = append(g.servers, srv)
	g.mu.Unlock()
	g.Log.Info("listening", "listener", name, "address", ln.Addr().String(), "tls", srv.TLSConfig != nil)
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		var err error
		if srv.TLSConfig != nil {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			g.fail(name, err)
		}
	}()
}

// OnStop registers a function to run during shutdown, after the HTTP servers
// have stopped. Functions run in reverse order of registration.
func (g *Group) OnStop(fn func()) {
	g.mu.Lock()
	g.closers = append(g.closers, fn)
	g.mu.Unlock()
}

// Wait blocks until the group stops and returns the error that stopped it,
// or nil after a signal.
func (g *Group) Wait() error {
	<-g.ctx.Done()
	grace := g.Grace
	if grace <= 0 {
		grace = 10 * time.Second
	}
	g.mu.Lock()
	servers, closers := g.servers, g.closers
	g.mu.Unlock()
	sd, cancel := context.WithTimeout(context.Background(), grace)
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func(s *http.Server) {
			defer wg.Done()
			if err := s.Shutdown(sd); err != nil {
				// Long polls and tunnels that outlive the grace period.
				s.Close()
			}
		}(s)
	}
	wg.Wait()
	cancel()
	for i := len(closers) - 1; i >= 0; i-- {
		closers[i]()
	}
	g.wg.Wait()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.err
}

// Listen opens a TCP listener.
func Listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	return ln, nil
}

// Every calls fn at the given interval until ctx ends. A failure is logged
// and the loop continues: one unreachable dependency must not end the
// process.
func Every(ctx context.Context, interval time.Duration, log *slog.Logger, what string, fn func(context.Context) error) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			err := fn(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				if !failing {
					log.Warn(what+" failed", "error", err.Error())
				}
				failing = true
			case err == nil && failing:
				log.Info(what + " recovered")
				failing = false
			}
		}
	}
}

// ---- certificates ----------------------------------------------------------

// Keypair is a certificate read from files and re-read when they change, so
// that short-lived certificates can be rotated without a restart.
type Keypair struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
	// Log, when set, receives reload results.
	Log *slog.Logger
}

const keypairRecheck = 30 * time.Second

func keyFileSafe(path string) (os.FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("%s is accessible by everybody (mode %o); private keys must not be", path, st.Mode().Perm())
	}
	return st, nil
}

// LoadKeypair reads the certificate and key. A key file that everybody can
// read is refused.
func LoadKeypair(f config.TLSFiles) (*Keypair, error) {
	k := &Keypair{certFile: f.Cert, keyFile: f.Key}
	if err := k.load(); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *Keypair) load() error {
	st, err := keyFileSafe(k.keyFile)
	if err != nil {
		return err
	}
	cst, err := os.Stat(k.certFile)
	if err != nil {
		return err
	}
	c, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		return fmt.Errorf("certificate %s: %w", k.certFile, err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return err
		}
	}
	k.cert = &c
	k.modTime = st.ModTime()
	if cst.ModTime().After(k.modTime) {
		k.modTime = cst.ModTime()
	}
	return nil
}

// Get returns the current certificate, re-reading the files when they have
// changed. A failed reload keeps the certificate in use.
func (k *Keypair) Get() *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	if now := time.Now(); now.Sub(k.checked) >= keypairRecheck {
		k.checked = now
		newest := time.Time{}
		for _, p := range []string{k.certFile, k.keyFile} {
			if st, err := os.Stat(p); err == nil && st.ModTime().After(newest) {
				newest = st.ModTime()
			}
		}
		if newest.After(k.modTime) {
			old := k.cert
			if err := k.load(); err != nil {
				k.cert = old
				if k.Log != nil {
					k.Log.Warn("certificate reload failed; keeping the one in use", "file", k.certFile, "error", err.Error())
				}
			} else if k.Log != nil {
				k.Log.Info("certificate reloaded", "file", k.certFile, "notAfter", k.cert.Leaf.NotAfter.UTC().Format(time.RFC3339))
			}
		}
	}
	return k.cert
}

// ID returns the SPIFFE identity in the certificate.
func (k *Keypair) ID(trustDomain string) (identity.ID, error) {
	return identity.FromCertificate(k.Get().Leaf, trustDomain)
}

// Expect checks that the certificate carries the wanted identity. Starting
// with somebody else's certificate fails at once instead of at the first
// request.
func (k *Keypair) Expect(want identity.ID) error {
	got, err := k.ID(want.TrustDomain)
	if err != nil {
		return fmt.Errorf("certificate %s: %w", k.certFile, err)
	}
	if got != want {
		return fmt.Errorf("certificate %s is %s, the configuration says %s", k.certFile, got, want)
	}
	return nil
}

// LoadPool reads the PEM certificates of a CA file.
func LoadPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%s contains no certificate", path)
	}
	return pool, nil
}

// ServerTLS is identity.ServerTLS with a certificate that follows its files.
func ServerTLS(k *Keypair, pool *x509.CertPool, requireClient bool, alpn ...string) *tls.Config {
	cfg := identity.ServerTLS(*k.Get(), pool, requireClient, alpn...)
	cfg.Certificates = nil
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return k.Get(), nil }
	return cfg
}

// ClientTLS is identity.ClientTLS with a certificate that follows its files.
func ClientTLS(k *Keypair, pool *x509.CertPool, trustDomain, wantRole, wantName string, alpn ...string) *tls.Config {
	cfg := identity.ClientTLS(nil, pool, trustDomain, wantRole, wantName, alpn...)
	if k != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return k.Get(), nil }
	}
	return cfg
}

// ---- HTTP helpers ----------------------------------------------------------

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(s int) {
	if w.status == 0 {
		w.status = s
	}
	w.ResponseWriter.WriteHeader(s)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the real writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// AccessLog logs one line per request: method, path, status, duration and -
// on mutual TLS listeners - the identity of the caller. The query string and
// every header stay out of the log, because that is where credentials are.
func AccessLog(log *slog.Logger, trustDomain string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		attrs := []any{"method", r.Method, "path", r.URL.Path, "status", sw.status, "bytes", sw.bytes, "durationMs", time.Since(start).Milliseconds()}
		if id := w.Header().Get("Stit-Request-Id"); id != "" {
			attrs = append(attrs, "requestId", id)
		}
		if r.TLS != nil && trustDomain != "" {
			if id, err := identity.PeerID(*r.TLS, trustDomain); err == nil {
				attrs = append(attrs, "peer", id.String())
			}
		}
		level := slog.LevelInfo
		switch {
		case sw.status >= 500:
			level = slog.LevelWarn
		case sw.status < 400 && r.URL.Path == "/agent/v1/sync":
			// Every instance long-polls here all the time.
			level = slog.LevelDebug
		}
		log.Log(r.Context(), level, "request", attrs...)
	})
}

// RequirePeer admits only callers whose verified certificate passes allow.
// /healthz stays open to whoever completed the TLS handshake.
func RequirePeer(trustDomain string, allow func(identity.ID) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if r.TLS == nil {
			http.Error(w, `{"error":{"code":"identity_required"}}`, http.StatusUnauthorized)
			return
		}
		id, err := identity.PeerID(*r.TLS, trustDomain)
		if err != nil {
			http.Error(w, `{"error":{"code":"identity_required"}}`, http.StatusUnauthorized)
			return
		}
		if !allow(id) {
			http.Error(w, `{"error":{"code":"caller_not_allowed"}}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Health is the state behind the health listener.
type Health struct {
	// Ready reports whether the process can do its job right now; nil means
	// ready as soon as it is alive. The detail is returned to the prober.
	Ready func(ctx context.Context) (bool, map[string]any)
	// Stats is added to /readyz output when set.
	Stats func() map[string]int64
}

// Handler serves /healthz (liveness) and /readyz (readiness).
func (h *Health) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		ready, detail := true, map[string]any{}
		if h.Ready != nil {
			ready, detail = h.Ready(ctx)
			if detail == nil {
				detail = map[string]any{}
			}
		}
		detail["ready"] = ready
		if h.Stats != nil {
			detail["stats"] = h.Stats()
		}
		w.Header().Set("Content-Type", "application/json")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(detail)
	})
	mux.HandleFunc("GET /metrics", h.metrics)
	return mux
}

// metrics serves the Prometheus text exposition format: readiness, the
// process's own counters and a few runtime gauges. No labels carry user
// data; counter names are the fixed reason codes of the component.
func (h *Health) metrics(w http.ResponseWriter, r *http.Request) {
	ready := true
	if h.Ready != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		ready, _ = h.Ready(ctx)
		cancel()
	}
	var b strings.Builder
	gauge := func(name, help string, v float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
	}
	gauge("stit_up", "1 while the process runs.", 1)
	r01 := 0.0
	if ready {
		r01 = 1
	}
	gauge("stit_ready", "1 when the process can do its job (verified policy, confirmed state).", r01)
	if h.Stats != nil {
		stats := h.Stats()
		keys := make([]string, 0, len(stats))
		for k := range stats {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("# HELP stit_events_total Decisions and outcomes of this component, by reason code.\n# TYPE stit_events_total counter\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "stit_events_total{event=%q} %d\n", promLabel(k), stats[k])
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	gauge("stit_go_goroutines", "Goroutines.", float64(runtime.NumGoroutine()))
	gauge("stit_go_heap_bytes", "Heap in use, bytes.", float64(ms.HeapInuse))
	gauge("stit_build_info", "Version of the binary, as a label.", 1)
	out := strings.Replace(b.String(), "stit_build_info 1", fmt.Sprintf("stit_build_info{version=%q} 1", promLabel(Version)), 1)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, out)
}

// promLabel keeps a label value printable and short.
func promLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ServeHealth starts the health listener when one is configured.
func (g *Group) ServeHealth(cfg config.Health, h *Health) error {
	if cfg.Listen == "" {
		return nil
	}
	ln, err := Listen(cfg.Listen)
	if err != nil {
		return err
	}
	g.Serve("health", &http.Server{Handler: h.Handler()}, ln)
	return nil
}

// ---- stores and key maps ---------------------------------------------------

// OpenStore opens the store a configuration names.
func OpenStore(ctx context.Context, c config.Store, log *slog.Logger) (store.Store, error) {
	switch c.Driver {
	case "memory":
		log.Warn("using the in-memory store: nothing survives a restart; for evaluation only")
		return store.NewMemory(), nil
	case "postgres":
		pg, err := store.OpenPostgres(ctx, c.URL)
		if err != nil {
			// The URL carries the password; the driver's error may quote it.
			return nil, errors.New("cannot connect to PostgreSQL (check the URL, the network and the credentials)")
		}
		switch c.AppRole {
		case "":
		case "none":
			pg.AppRole = ""
		default:
			pg.AppRole = c.AppRole
		}
		if c.Migrate {
			if err := pg.Migrate(ctx); err != nil {
				pg.Close()
				return nil, fmt.Errorf("migrations: %w", err)
			}
			log.Info("database migrations are applied")
		}
		return pg, nil
	}
	return nil, fmt.Errorf("unknown store driver %q", c.Driver)
}

// sweeper is implemented by stores that need periodic housekeeping.
type sweeper interface {
	Sweep(ctx context.Context) error
}

// SweepLoop removes expired single-use records and old budget windows from
// stores that keep them.
func SweepLoop(g *Group, st store.Store) {
	sw, ok := st.(sweeper)
	if !ok {
		return
	}
	g.Go("store sweep", func(ctx context.Context) error {
		return Every(ctx, 10*time.Minute, g.Log, "store sweep", sw.Sweep)
	})
}

// readStructured decodes a small YAML or JSON file (JSON is YAML).
func readStructured(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := yaml.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// keyMap merges an inline map of public keys with one read from a file.
func keyMap(inline map[string]string, file string) (map[string]string, error) {
	out := map[string]string{}
	if file != "" {
		if err := readStructured(file, &out); err != nil {
			return nil, err
		}
	}
	for k, v := range inline {
		out[k] = v
	}
	if len(out) == 0 {
		return nil, errors.New("no public keys configured")
	}
	return out, nil
}
