package run

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/store"
)

const td = "stit.test"

func quiet() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

// issue writes a certificate for id and returns its files.
func issue(t *testing.T, ca *identity.CA, id identity.ID, hosts ...string) config.TLSFiles {
	t.Helper()
	leaf, err := ca.Issue(id, time.Hour, hosts...)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, caPath, err := leaf.WriteFiles(t.TempDir(), id.Role, ca.CertPEM())
	if err != nil {
		t.Fatal(err)
	}
	return config.TLSFiles{Cert: cert, Key: key, CA: caPath}
}

func newCA(t *testing.T) *identity.CA {
	t.Helper()
	ca, err := identity.NewCA(td, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestMainFlagsAndExitCodes(t *testing.T) {
	opts := MainOptions{Name: "stit-test", Summary: "test binary", Dev: "development mode", Subcommands: []string{"migrate   apply migrations"}}
	var got *Cmd
	ok := func(c *Cmd) error { got = c; return nil }
	run := func(start func(*Cmd) error, args ...string) (int, string) {
		var buf bytes.Buffer
		got = nil
		return Main(opts, args, &buf, start), buf.String()
	}
	if code, out := run(ok, "--version"); code != 0 || !strings.Contains(out, "stit-test "+Version) || got != nil {
		t.Fatalf("--version: %d %q", code, out)
	}
	if code, out := run(ok, "--help"); code != 0 || !strings.Contains(out, "migrate") || !strings.Contains(out, "-config") || got != nil {
		t.Fatalf("--help: %d %q", code, out)
	}
	if code, _ := run(ok, "--nope"); code != 2 || got != nil {
		t.Fatalf("unknown flag: %d", code)
	}
	if code, out := run(ok, "--log-level", "loud"); code != 2 || !strings.Contains(out, "unknown log level") || got != nil {
		t.Fatalf("bad log level: %d %q", code, out)
	}
	code, _ := run(ok, "--config", "/etc/x.yaml", "--dev", "--check", "migrate")
	if code != 0 || got == nil || got.ConfigPath != "/etc/x.yaml" || !got.Dev || !got.Check || len(got.Args) != 1 || got.Args[0] != "migrate" || got.Ctx == nil || got.Log == nil {
		t.Fatalf("flags: %d %+v", code, got)
	}
	// A failure is one JSON log line and exit code 1.
	code, out := run(func(*Cmd) error { return errors.New("boom") })
	var line map[string]any
	if code != 1 || json.Unmarshal([]byte(strings.TrimSpace(out)), &line) != nil || line["error"] != "boom" || line["service"] != "stit-test" || line["level"] != "ERROR" {
		t.Fatalf("failure: %d %q", code, out)
	}
	// A binary without --dev does not have the flag.
	var buf bytes.Buffer
	if code := Main(MainOptions{Name: "stit-relay"}, []string{"--dev"}, &buf, ok); code != 2 {
		t.Fatalf("--dev on a binary without it: %d", code)
	}

	// Load: the file is required, strictly decoded, and the environment is applied.
	c := &Cmd{Env: func(k string) string { return map[string]string{"STIT_DATABASE_URL": "postgres://x"}[k] }}
	var cfg config.Control
	if err := c.Load(&cfg); err == nil {
		t.Fatal("no --config was accepted")
	}
	c.ConfigPath = filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(c.ConfigPath, []byte("trustDomain: stit.test\nstore: {driver: postgres}\n"), 0o600)
	if err := c.Load(&cfg); err != nil || cfg.Store.URL != "postgres://x" {
		t.Fatalf("Load: %v %+v", err, cfg.Store)
	}
	os.WriteFile(c.ConfigPath, []byte("trustDomian: stit.test\n"), 0o600)
	if err := c.Load(&cfg); err == nil {
		t.Fatal("a misspelled key was accepted")
	}
}

func TestLoggerIsJSONWithService(t *testing.T) {
	var buf bytes.Buffer
	log, err := Logger(&buf, "warn", "stit-x")
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hidden")
	log.Warn("shown", "k", 1)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil || line["msg"] != "shown" || line["service"] != "stit-x" {
		t.Fatalf("log output: %q", buf.String())
	}
}

func TestKeypair(t *testing.T) {
	ca := newCA(t)
	id := identity.ID{TrustDomain: td, Role: identity.RoleRelay, Name: "zone-a"}
	files := issue(t, ca, id)
	k, err := LoadKeypair(files)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.ID(td); err != nil || got != id {
		t.Fatalf("identity: %v %v", got, err)
	}
	if err := k.Expect(id); err != nil {
		t.Fatal(err)
	}
	// Somebody else's certificate fails at start, not at the first request.
	if err := k.Expect(identity.ID{TrustDomain: td, Role: identity.RoleRelay, Name: "zone-b"}); err == nil {
		t.Fatal("a certificate of another zone was accepted")
	}
	if err := k.Expect(identity.Control(td)); err == nil {
		t.Fatal("a relay certificate was accepted as the control plane's")
	}

	// Rotation: new files are picked up without a restart; a broken
	// replacement keeps the certificate in use.
	first := k.Get().Leaf.SerialNumber
	next, err := ca.Issue(id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(files.Cert)
	if _, _, _, err := next.WriteFiles(dir, id.Role, ca.CertPEM()); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	os.Chtimes(files.Cert, future, future)
	os.Chtimes(files.Key, future, future)
	k.checked = time.Time{}
	if got := k.Get().Leaf.SerialNumber; got.Cmp(first) == 0 {
		t.Fatal("the rotated certificate was not loaded")
	}
	second := k.Get().Leaf.SerialNumber
	os.WriteFile(files.Cert, []byte("not a certificate"), 0o644)
	future = future.Add(2 * time.Second)
	os.Chtimes(files.Cert, future, future)
	k.checked = time.Time{}
	if got := k.Get(); got == nil || got.Leaf.SerialNumber.Cmp(second) != 0 {
		t.Fatal("a broken replacement displaced the certificate in use")
	}

	// A private key everybody can read is refused.
	open := issue(t, ca, id)
	if err := os.Chmod(open.Key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeypair(open); err == nil || !strings.Contains(err.Error(), "accessible by everybody") {
		t.Fatalf("a world-readable key was loaded: %v", err)
	}
	// Group-readable is what orchestrators mount; it is accepted for TLS keys.
	os.Chmod(open.Key, 0o640)
	if _, err := LoadKeypair(open); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPool(open.Key); err == nil {
		t.Fatal("a file without certificates was accepted as a CA")
	}
}

// Mutual TLS as the services use it: the chain decides who may connect, the
// role decides who is asked.
func TestMutualTLSAndRequirePeer(t *testing.T) {
	ca := newCA(t)
	pool, err := LoadPool(issue(t, ca, identity.Control(td)).CA)
	if err != nil {
		t.Fatal(err)
	}
	load := func(id identity.ID, hosts ...string) *Keypair {
		k, err := LoadKeypair(issue(t, ca, id, hosts...))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	signerID := identity.ID{TrustDomain: td, Role: identity.RoleSigner, Name: "policy"}
	server := load(signerID, "127.0.0.1")
	onlyControl := func(id identity.ID) bool { return id.Role == identity.RoleControl }
	h := AccessLog(quiet(), td, RequirePeer(td, onlyControl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("signed")) })))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, TLSConfig: ServerTLS(server, pool, true), ErrorLog: slog.NewLogLogger(quiet().Handler(), slog.LevelDebug)}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	url := "https://" + ln.Addr().String()

	get := func(client *Keypair, wantRole, wantName, path string) (int, error) {
		hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: ClientTLS(client, pool, td, wantRole, wantName)}}
		defer hc.CloseIdleConnections()
		resp, err := hc.Get(url + path)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	control := load(identity.Control(td))
	if code, err := get(control, identity.RoleSigner, "policy", "/v1/cosign"); err != nil || code != http.StatusOK {
		t.Fatalf("the control plane was not served: %d %v", code, err)
	}
	// A valid certificate of the deployment, but not the control plane's.
	relay := load(identity.ID{TrustDomain: td, Role: identity.RoleRelay, Name: "zone-a"})
	if code, err := get(relay, identity.RoleSigner, "policy", "/v1/cosign"); err != nil || code != http.StatusForbidden {
		t.Fatalf("a relay asked the signer: %d %v", code, err)
	}
	if code, err := get(relay, identity.RoleSigner, "policy", "/healthz"); err != nil || code != http.StatusOK {
		t.Fatalf("healthz for a certificate holder: %d %v", code, err)
	}
	// No certificate: the handshake fails.
	if _, err := get(nil, identity.RoleSigner, "policy", "/healthz"); err == nil {
		t.Fatal("a client without a certificate was served")
	}
	// The client checks who answers: another role or name is refused.
	if _, err := get(control, identity.RoleRelay, "", "/healthz"); err == nil {
		t.Fatal("the client accepted a signer where it expected a relay")
	}
	if _, err := get(control, identity.RoleSigner, "other", "/healthz"); err == nil {
		t.Fatal("the client accepted another signer")
	}
	// A certificate of another CA is nobody.
	foreign, err := LoadKeypair(issue(t, newCA(t), identity.Control(td)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(foreign, identity.RoleSigner, "policy", "/v1/cosign"); err == nil {
		t.Fatal("a certificate of another CA was served")
	}
	// Without TLS there is no identity at all.
	rec := httptest.NewRecorder()
	RequirePeer(td, onlyControl, http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest("POST", "/v1/cosign", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("plain HTTP: %d", rec.Code)
	}
}

func TestAccessLogKeepsCredentialsOut(t *testing.T) {
	var buf bytes.Buffer
	log, _ := Logger(&buf, "debug", "stit-x")
	h := AccessLog(log, "", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Stit-Request-Id", "req-1")
		w.WriteHeader(http.StatusTeapot)
	}))
	req := httptest.NewRequest("GET", "/v1/sessions?token=query-secret", nil)
	req.Header.Set("Authorization", "Bearer header-secret")
	h.ServeHTTP(httptest.NewRecorder(), req)
	out := buf.String()
	if strings.Contains(out, "secret") || !strings.Contains(out, `"path":"/v1/sessions"`) || !strings.Contains(out, `"status":418`) || !strings.Contains(out, `"requestId":"req-1"`) {
		t.Fatalf("access log: %s", out)
	}
	buf.Reset()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/healthz", nil))
	if buf.Len() != 0 {
		t.Fatalf("health probes are logged: %s", buf.String())
	}
}

func TestHealth(t *testing.T) {
	ready := false
	h := (&Health{Ready: func(context.Context) (bool, map[string]any) { return ready, map[string]any{"revision": 7} },
		Stats: func() map[string]int64 { return map[string]int64{"flows": 3} }}).Handler()
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code, rec.Body.String()
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Fatalf("healthz: %d", code)
	}
	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, `"ready":false`) {
		t.Fatalf("not ready: %d %s", code, body)
	}
	ready = true
	if code, body := get("/readyz"); code != http.StatusOK || !strings.Contains(body, `"revision":7`) || !strings.Contains(body, `"flows":3`) {
		t.Fatalf("ready: %d %s", code, body)
	}
	if code, body := get("/metrics"); code != http.StatusOK || !strings.Contains(body, "stit_ready 1\n") || !strings.Contains(body, `stit_events_total{event="flows"} 3`) ||
		!strings.Contains(body, "# TYPE stit_events_total counter") || !strings.Contains(body, "stit_build_info{version=") {
		t.Fatalf("metrics: %d %s", code, body)
	}
	ready = false
	if _, body := get("/metrics"); !strings.Contains(body, "stit_ready 0\n") {
		t.Fatalf("metrics while not ready: %s", body)
	}
	if code, _ := get("/nothing"); code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", code)
	}
	if code, body := func() (int, string) {
		rec := httptest.NewRecorder()
		(&Health{}).Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/readyz", nil))
		return rec.Code, rec.Body.String()
	}(); code != http.StatusOK || !strings.Contains(body, `"ready":true`) {
		t.Fatalf("default readiness: %d %s", code, body)
	}
}

func TestGroupStopsTogether(t *testing.T) {
	// A signal: servers shut down, closers run, Wait returns nil.
	ctx, cancel := context.WithCancel(context.Background())
	g := NewGroup(ctx, quiet())
	ln, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.Serve("http", &http.Server{Handler: http.NotFoundHandler()}, ln)
	var order []string
	var mu sync.Mutex
	g.OnStop(func() { mu.Lock(); order = append(order, "first"); mu.Unlock() })
	g.OnStop(func() { mu.Lock(); order = append(order, "second"); mu.Unlock() })
	loopDone := make(chan struct{})
	g.Go("loop", func(ctx context.Context) error { <-ctx.Done(); close(loopDone); return ctx.Err() })
	if resp, err := http.Get("http://" + ln.Addr().String() + "/"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	cancel()
	if err := g.Wait(); err != nil {
		t.Fatalf("Wait after a signal: %v", err)
	}
	<-loopDone
	if strings.Join(order, ",") != "second,first" {
		t.Fatalf("closers ran as %v", order)
	}
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		t.Fatal("the listener is still open")
	}

	// A member that fails stops everything and is the error of the group.
	g = NewGroup(context.Background(), quiet())
	g.Go("other", func(ctx context.Context) error { <-ctx.Done(); return nil })
	g.Go("broken", func(context.Context) error { return errors.New("disk full") })
	done := make(chan error, 1)
	go func() { done <- g.Wait() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "broken: disk full") {
			t.Fatalf("Wait: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a failed member did not stop the group")
	}
	if _, err := Listen("256.0.0.1:1"); err == nil {
		t.Fatal("an impossible address was accepted")
	}
}

func TestEveryKeepsGoingAfterFailures(t *testing.T) {
	var buf bytes.Buffer
	log, _ := Logger(&buf, "info", "stit-x")
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	err := Every(ctx, time.Millisecond, log, "delivery", func(context.Context) error {
		n++
		switch {
		case n <= 3:
			return errors.New("unreachable")
		case n == 6:
			cancel()
		}
		return nil
	})
	if err != nil || n != 6 {
		t.Fatalf("Every: %v after %d calls", err, n)
	}
	// One line when it starts failing, one when it recovers; not one per try.
	if out := buf.String(); strings.Count(out, "delivery failed") != 1 || strings.Count(out, "delivery recovered") != 1 {
		t.Fatalf("log: %s", out)
	}
}

func TestScopes(t *testing.T) {
	var s scopes
	s.add("workshop", "production")
	s.add("workshop", "staging")
	s.add("acme", "production")
	s.add("workshop", "production")
	s.add("", "production")
	s.add("x", "")
	envs := s.environments()
	if len(envs) != 3 || envs[0] != [2]string{"acme", "production"} || envs[2] != [2]string{"workshop", "staging"} {
		t.Fatalf("environments: %v", envs)
	}
	if got := strings.Join(s.tenants(), ","); got != "acme,workshop" {
		t.Fatalf("tenants: %s", got)
	}
}

func TestOutboxDelivery(t *testing.T) {
	st := store.NewMemory()
	ctx := context.Background()
	enqueue := func(topic string, payload any) {
		t.Helper()
		if err := st.Tx(ctx, "workshop", func(tx store.Tx) error { return tx.Enqueue(topic, payload) }); err != nil {
			t.Fatal(err)
		}
	}
	enqueue("breakglass", map[string]any{"subject": "hana"})
	enqueue("order.refunded", map[string]any{"order": "o-1001"})

	secret := []byte("0123456789abcdef")
	var mu sync.Mutex
	var seen []map[string]any
	fail := true
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// Verify as a receiver would.
		sig := r.Header.Get("Stit-Signature")
		ts, mac, _ := strings.Cut(strings.TrimPrefix(sig, "t="), ",v1=")
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(ts + "."))
		m.Write(body)
		if hex.EncodeToString(m.Sum(nil)) != mac {
			t.Errorf("signature %q does not verify", sig)
		}
		mu.Lock()
		defer mu.Unlock()
		if fail {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var msg map[string]any
		json.Unmarshal(body, &msg)
		msg["deliveryId"] = r.Header.Get("Stit-Delivery-Id")
		seen = append(seen, msg)
	}))
	defer hook.Close()
	o := &outbox{store: st, log: quiet(), sink: "webhook", url: hook.URL, secret: secret, client: hook.Client()}

	// A sink that refuses: nothing is marked done.
	if err := o.deliver(ctx); err == nil {
		t.Fatal("a refused delivery was reported as success")
	}
	if items, _ := st.Outbox(ctx, 10); len(items) != 2 {
		t.Fatalf("messages were dropped after a failed delivery: %d left", len(items))
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	if err := o.deliver(ctx); err != nil {
		t.Fatal(err)
	}
	if items, _ := st.Outbox(ctx, 10); len(items) != 0 {
		t.Fatalf("%d messages left after delivery", len(items))
	}
	if len(seen) != 2 || seen[0]["topic"] != "breakglass" || seen[0]["tenant"] != "workshop" || seen[1]["topic"] != "order.refunded" || seen[0]["deliveryId"] == "" {
		t.Fatalf("delivered: %v", seen)
	}
	if p, _ := seen[0]["payload"].(map[string]any); p["subject"] != "hana" {
		t.Fatalf("payload: %v", seen[0])
	}
	// Nothing waiting: no request.
	if err := o.deliver(ctx); err != nil || len(seen) != 2 {
		t.Fatalf("idle delivery: %v %d", err, len(seen))
	}

	// The log sink writes the message and marks it done.
	enqueue("license.issued", map[string]any{"license": "l-1"})
	var buf bytes.Buffer
	log, _ := Logger(&buf, "info", "stit-control")
	if err := (&outbox{store: st, log: log, sink: "log"}).deliver(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"topic":"license.issued"`) || !strings.Contains(buf.String(), `"license":"l-1"`) {
		t.Fatalf("log sink: %s", buf.String())
	}
	if items, _ := st.Outbox(ctx, 10); len(items) != 0 {
		t.Fatal("the log sink left the message in the outbox")
	}

	at := time.Unix(1700000000, 0)
	if a, b := OutboxSignature(secret, []byte("x"), at), OutboxSignature(secret, []byte("y"), at); a == b || !strings.HasPrefix(a, "t=1700000000,v1=") {
		t.Fatalf("signature: %s %s", a, b)
	}
}

func TestSecretsAndQueueKey(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "webhook")
	os.WriteFile(file, []byte("from-file\n"), 0o600)
	env := func(k string) string { return map[string]string{"HOOK": "from-env"}[k] }
	got, err := loadSecrets(map[string]config.SecretSource{"secret:a": {Env: "HOOK"}, "secret:b": {File: file}}, env)
	if err != nil || string(got["secret:a"]) != "from-env" || string(got["secret:b"]) != "from-file" {
		t.Fatalf("secrets: %v %v", got, err)
	}
	if _, err := loadSecrets(map[string]config.SecretSource{"secret:a": {Env: "MISSING"}}, env); err == nil {
		t.Fatal("an empty environment variable was accepted as a secret")
	}
	os.Chmod(file, 0o644)
	if _, err := loadSecrets(map[string]config.SecretSource{"secret:b": {File: file}}, env); err == nil {
		t.Fatal("a world-readable secret file was accepted")
	}
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, []byte("\n"), 0o600)
	if _, err := loadSecrets(map[string]config.SecretSource{"secret:c": {File: empty}}, env); err == nil {
		t.Fatal("an empty secret file was accepted")
	}

	raw := make([]byte, 32)
	rand.Read(raw)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		if k, err := decodeQueueKey(enc.EncodeToString(raw) + "\n"); err != nil || !bytes.Equal(k, raw) {
			t.Fatalf("queue key: %v", err)
		}
	}
	for _, bad := range []string{"", "short", base64.StdEncoding.EncodeToString(raw[:16])} {
		if _, err := decodeQueueKey(bad); err == nil {
			t.Fatalf("queue key %q was accepted", bad)
		}
	}
}

func TestNewSigner(t *testing.T) {
	dir := t.TempDir()
	cosign, err := keys.Generate(keys.Cosign)
	if err != nil {
		t.Fatal(err)
	}
	if err := cosign.Save(dir); err != nil {
		t.Fatal(err)
	}
	bundle, _ := keys.Generate(keys.Bundle)
	reviewer, _ := keys.Generate("device")
	pins := filepath.Join(dir, "control-keys.json")
	raw, _ := json.Marshal(map[string]string{bundle.ID: jose.B64(bundle.Public())})
	os.WriteFile(pins, raw, 0o644)
	approvers := filepath.Join(dir, "approvers.yaml")
	os.WriteFile(approvers, []byte("vera: [\""+jose.B64(reviewer.Public())+"\"]\n"), 0o644)

	cfg := &config.Signer{KeyDir: dir, ControlKeysFile: pins, ApproversFile: approvers, StatePath: filepath.Join(dir, "state.json")}
	s, err := NewSigner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.MinApprovals != 1 || len(s.Control) != 1 || len(s.Approvers["vera"]) != 1 || s.Key.ID != cosign.ID || s.StatePath == "" {
		t.Fatalf("signer: %+v", s)
	}
	// Inline keys add to the file.
	second, _ := keys.Generate("device")
	cfg.Approvers = map[string][]string{"vera": {jose.B64(second.Public())}, "nina": {jose.B64(second.Public())}}
	if s, err = NewSigner(cfg); err != nil || len(s.Approvers["vera"]) != 2 || len(s.Approvers["nina"]) != 1 {
		t.Fatalf("merged approvers: %v %v", s, err)
	}

	bad := map[string]func(c *config.Signer){
		"no cosign key":         func(c *config.Signer) { c.KeyDir = t.TempDir() },
		"no control keys":       func(c *config.Signer) { c.ControlKeysFile = "" },
		"malformed control key": func(c *config.Signer) { c.ControlKeys = map[string]string{"k": "AAAA"} },
		"own key as control's":  func(c *config.Signer) { c.ControlKeys = map[string]string{cosign.ID: jose.B64(cosign.Public())} },
		"malformed approver":    func(c *config.Signer) { c.Approvers = map[string][]string{"vera": {"not-a-key"}} },
		"more approvals than approvers": func(c *config.Signer) {
			three := 3
			c.MinApprovals = &three
		},
	}
	for name, edit := range bad {
		c := &config.Signer{KeyDir: dir, ControlKeysFile: pins, ApproversFile: approvers, StatePath: cfg.StatePath}
		edit(c)
		if _, err := NewSigner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The development users are for --dev only; what matters is that the list
// is usable by the example policy and that nobody in it is a superuser by
// accident.
func TestDevUsers(t *testing.T) {
	seen := map[string]bool{}
	for _, u := range DevUsers() {
		if u.Subject == "" || u.Tenant != DevTenant || seen[u.Subject] {
			t.Fatalf("dev user %+v", u)
		}
		seen[u.Subject] = true
	}
	for _, want := range []string{"olga", "vera", "oto", "mila", "c-77"} {
		if !seen[want] {
			t.Fatalf("the example needs %s", want)
		}
	}
}

func TestProbe(t *testing.T) {
	ready := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/moved":
			http.Redirect(w, r, "/healthz", http.StatusFound)
		case r.URL.Path == "/readyz" && !ready:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	if err := Probe(srv.URL + "/healthz"); err != nil {
		t.Fatal(err)
	}
	ready = false
	if err := Probe(srv.URL + "/readyz"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("a process that is not ready passed the probe: %v", err)
	}
	if err := Probe(srv.URL + "/moved"); err == nil {
		t.Fatal("a redirect passed the probe")
	}
	closed := srv.URL
	srv.Close()
	if err := Probe(closed + "/healthz"); err == nil {
		t.Fatal("a closed port passed the probe")
	}
	// It is a health check, not an HTTP client for the image.
	for _, u := range []string{"http://example.com/healthz", "http://10.0.0.1:8081/healthz", "https://127.0.0.1:8081/healthz", "127.0.0.1:8081", "http://user@127.0.0.1/", "file:///etc/passwd"} {
		if err := Probe(u); err == nil {
			t.Errorf("Probe(%q) was attempted", u)
		}
	}
	// Through Main: exit code 0 or 1, no configuration needed.
	live := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer live.Close()
	var buf bytes.Buffer
	never := func(*Cmd) error { t.Fatal("--probe started the service"); return nil }
	if code := Main(MainOptions{Name: "stit-x"}, []string{"--probe", live.URL + "/healthz"}, &buf, never); code != 0 {
		t.Fatalf("--probe of a live process: %d %s", code, buf.String())
	}
	if code := Main(MainOptions{Name: "stit-x"}, []string{"--probe", closed + "/healthz"}, &buf, never); code != 1 {
		t.Fatalf("--probe of a dead process: %d", code)
	}
}
