// Package smoke runs the real binaries against each other: the `stit` CLI
// creates the CA and the key set, stit-control (--dev, in-memory store),
// stit-signer, stit-relay and the Rust stit-connector are started as
// processes, the Workshop example policy is proposed, approved and released
// through the CLI, and bytes travel through `stit connect` to a destination
// that only the connector can name - until the session is revoked.
//
// Nothing here is wired in process: what passes is what an operator runs.
package smoke

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
)

const (
	trustDomain = "stit.test"
	tenant      = "workshop"
	environment = "production"
	site        = "belgrade-dc"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the repository")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// connectorBin locates the Rust connector: STIT_CONNECTOR_BIN, otherwise the
// newest of the release and debug builds.
func connectorBin(root string) (string, error) {
	if p := os.Getenv("STIT_CONNECTOR_BIN"); p != "" {
		return p, nil
	}
	best, newest := "", time.Time{}
	for _, profile := range []string{"release", "debug"} {
		p := filepath.Join(root, "agent", "target", profile, "stit-connector")
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.ModTime().After(newest) {
			best, newest = p, st.ModTime()
		}
	}
	if best == "" {
		return "", errors.New("stit-connector is not built (run `cargo build -p stit-connector` in agent/ or set STIT_CONNECTOR_BIN)")
	}
	return best, nil
}

// freePorts reserves n distinct loopback ports and releases them for the
// processes about to start.
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	var lns []net.Listener
	var out []int
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
		out = append(out, ln.Addr().(*net.TCPAddr).Port)
	}
	for _, ln := range lns {
		ln.Close()
	}
	return out
}

// echo is the private service: it echoes and counts.
type echo struct {
	addr     string
	accepted atomic.Int64
}

func newEcho(t *testing.T) *echo {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	e := &echo{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.accepted.Add(1)
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return e
}

type rig struct {
	t    *testing.T
	dir  string
	bin  string
	logs string
}

var (
	buildOnce sync.Once
	buildDir  string
	buildErr  error
)

// binaries builds every Go binary of the platform once per test run.
func binaries(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		if buildDir, buildErr = os.MkdirTemp("", "stit-smoke-bin-"); buildErr != nil {
			return
		}
		build := exec.Command("go", "build", "-o", buildDir+string(os.PathSeparator),
			"./cmd/stit", "./cmd/stit-control", "./cmd/stit-signer", "./cmd/stit-relay", "./cmd/stit-gateway", "./cmd/stit-broker", "./cmd/stit-license-signer", "./cmd/stit-egress")
		build.Dir = repoRoot(t)
		if out, err := build.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return buildDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if buildDir != "" {
		os.RemoveAll(buildDir)
	}
	os.Exit(code)
}

func newRig(t *testing.T, dir string) *rig {
	t.Helper()
	r := &rig{t: t, dir: dir, bin: binaries(t), logs: filepath.Join(dir, "logs")}
	if err := os.MkdirAll(r.logs, 0o700); err != nil {
		t.Fatal(err)
	}
	return r
}

// check runs `<binary> --check` and returns its output and whether it passed.
func (r *rig) check(bin string, args ...string) (string, bool) {
	out, err := exec.Command(filepath.Join(r.bin, bin), append([]string{"--check"}, args...)...).CombinedOutput()
	return string(out), err == nil
}

// httpsClient trusts the deployment CA and, when certDir is set, presents
// the certificate <certDir>/<base>.crt.
func (r *rig) httpsClient(caFile, certDir, base string) *http.Client {
	r.t.Helper()
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		r.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	if certDir != "" {
		cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, base+".crt"), filepath.Join(certDir, base+".key"))
		if err != nil {
			r.t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func (r *rig) alive(p *proc) {
	r.t.Helper()
	select {
	case <-p.done:
		r.t.Fatalf("%s exited: %v", p.name, p.err)
	default:
	}
}

// waitOK polls url until it answers 200.
func (r *rig) waitOK(hc *http.Client, url string, p *proc, timeout time.Duration) {
	r.t.Helper()
	waitFor(r.t, url, timeout, func() bool {
		r.alive(p)
		resp, err := hc.Get(url)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
}

// proc is a started binary.
type proc struct {
	name string
	cmd  *exec.Cmd
	log  string
	done chan struct{}
	err  error
}

func (r *rig) start(name, bin string, args ...string) *proc {
	r.t.Helper()
	return r.startEnv(name, nil, bin, args...)
}

// startEnv is start with additional environment variables.
func (r *rig) startEnv(name string, env []string, bin string, args ...string) *proc {
	r.t.Helper()
	logPath := filepath.Join(r.logs, name+".log")
	lf, err := os.Create(logPath)
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = lf, lf
	if err := cmd.Start(); err != nil {
		lf.Close()
		r.t.Fatalf("start %s: %v", name, err)
	}
	p := &proc{name: name, cmd: cmd, log: logPath, done: make(chan struct{})}
	go func() { p.err = cmd.Wait(); lf.Close(); close(p.done) }()
	r.t.Cleanup(func() {
		p.stop(5 * time.Second)
		if r.t.Failed() {
			if raw, err := os.ReadFile(logPath); err == nil {
				if len(raw) > 8000 {
					raw = raw[len(raw)-8000:]
				}
				r.t.Logf("---- %s log ----\n%s", name, raw)
			}
		}
	})
	return p
}

// stop asks the process to end and reports whether it did so by itself.
func (p *proc) stop(grace time.Duration) bool {
	select {
	case <-p.done:
		return true
	default:
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
		return true
	case <-time.After(grace):
		p.cmd.Process.Kill()
		<-p.done
		return false
	}
}

// result of one CLI invocation.
type result struct {
	stdout, stderr string
	code           int
}

// stit runs the CLI with a user's home directory.
func (r *rig) stit(home string, args ...string) result {
	r.t.Helper()
	cmd := exec.Command(filepath.Join(r.bin, "stit"), args...)
	cmd.Env = append(os.Environ(), "STIT_HOME="+home, "STIT_TOKEN=", "STIT_CONTROL=")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := result{stdout: out.String(), stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.code = ee.ExitCode()
	case err != nil:
		r.t.Fatalf("stit %v: %v", args, err)
	}
	return res
}

// ok runs the CLI and fails the test unless it succeeds.
func (r *rig) ok(home string, args ...string) string {
	r.t.Helper()
	res := r.stit(home, args...)
	if res.code != 0 {
		r.t.Fatalf("stit %s: exit %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), res.code, res.stdout, res.stderr)
	}
	return res.stdout
}

func (r *rig) write(name, content string) string {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return p
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

var destLine = regexp.MustCompile(`(?m)^(\s*destination:\s*)10\.0\.4\.12:5432$`)

func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("the smoke test builds and starts the binaries; skipped with -short")
	}
	root := repoRoot(t)
	connector, err := connectorBin(root)
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	r := newRig(t, dir)

	// ---- CA, certificates, keys: all through the CLI -----------------------
	pki, keysDir := filepath.Join(dir, "pki"), filepath.Join(dir, "keys")
	none := filepath.Join(dir, "no-home")
	r.ok(none, "ca", "init", "--dir", filepath.Join(pki, "ca"), "--trust-domain", trustDomain, "--validity", "720h")
	if m := mode(t, filepath.Join(pki, "ca", "ca.key")); m != 0o600 {
		t.Fatalf("ca.key has mode %o", m)
	}
	if res := r.stit(none, "ca", "init", "--dir", filepath.Join(pki, "ca"), "--trust-domain", trustDomain); res.code == 0 {
		t.Fatal("a second `ca init` overwrote the CA")
	}
	issue := func(out string, args ...string) {
		r.ok(none, append([]string{"ca", "issue", "--ca-dir", filepath.Join(pki, "ca"), "--out", filepath.Join(pki, out), "--ttl", "2h"}, args...)...)
	}
	issue("control", "--role", "control", "--host", "control.stit.internal,127.0.0.1")
	issue("signer", "--role", "signer", "--name", "policy", "--host", "127.0.0.1")
	issue("relay", "--role", "relay", "--name", "zone-a", "--host", "relay.stit.internal,127.0.0.1")
	issue("connector", "--role", "connector", "--tenant", tenant, "--env", environment, "--site", site, "--name", "connector-1")
	for _, k := range []string{"control/control.key", "signer/signer.key", "relay/relay.key", "connector/connector.key"} {
		if m := mode(t, filepath.Join(pki, k)); m != 0o600 {
			t.Fatalf("%s has mode %o", k, m)
		}
	}
	caCert := filepath.Join(pki, "ca", "ca.crt")
	r.ok(none, "keys", "generate", "--dir", keysDir, "--trust-domain", trustDomain, "--ca", caCert)
	for _, k := range []string{"control/grant.key", "control/lease.key", "control/revocation.key", "control/bundle.key", "control/audit.key", "signer/cosign.key"} {
		if m := mode(t, filepath.Join(keysDir, k)); m != 0o600 {
			t.Fatalf("%s has mode %o", k, m)
		}
	}
	if res := r.stit(none, "keys", "generate", "--dir", keysDir, "--trust-domain", trustDomain); res.code == 0 {
		t.Fatal("a second `keys generate` overwrote the key set")
	}
	trust := filepath.Join(keysDir, "trust.json")

	// Device keys; the signer pins the reviewer's.
	home := func(user string) string { return filepath.Join(dir, "users", user) }
	for _, u := range []string{"olga", "vera", "oto", "mila"} {
		r.ok(home(u), "device", "init")
	}
	veraKey := strings.TrimSpace(r.ok(home("vera"), "device", "pubkey"))

	// ---- configuration ---------------------------------------------------
	ports := freePorts(t, 6)
	apiPort, instancePort, signerPort, tunnelPort, clientsPort, localPort := ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]
	dest := newEcho(t)
	udpDest := newDatagramEcho(t)
	controlCfg := r.write("config/control.yaml", fmt.Sprintf(`trustDomain: %s
issuer: stit-control
store: {driver: memory}
keys: {dir: %s}
api:
  listen: 127.0.0.1:%d
  tls: {cert: %s, key: %s}
instance:
  listen: 127.0.0.1:%d
  tls: {cert: %s, key: %s, ca: %s}
signer: {url: "https://127.0.0.1:%d", name: policy}
relays: ["127.0.0.1:%d"]
tenants:
  - {name: %s, environments: [%s]}
audit: {anchorDir: %s, checkpointInterval: 1s}
rollout: {tickInterval: 200ms}
`, trustDomain, filepath.Join(keysDir, "control"), apiPort,
		filepath.Join(pki, "control", "control.crt"), filepath.Join(pki, "control", "control.key"), instancePort,
		filepath.Join(pki, "control", "control.crt"), filepath.Join(pki, "control", "control.key"), filepath.Join(pki, "control", "ca.crt"),
		signerPort, clientsPort, tenant, environment, filepath.Join(dir, "anchor")))
	signerCfg := r.write("config/signer.yaml", fmt.Sprintf(`trustDomain: %s
listen: 127.0.0.1:%d
tls: {cert: %s, key: %s, ca: %s}
keyDir: %s
controlKeysFile: %s
approvers:
  vera: ["%s"]
statePath: %s
`, trustDomain, signerPort, filepath.Join(pki, "signer", "signer.crt"), filepath.Join(pki, "signer", "signer.key"), filepath.Join(pki, "signer", "ca.crt"),
		filepath.Join(keysDir, "signer"), filepath.Join(keysDir, "signer", "control-keys.json"), veraKey, filepath.Join(dir, "signer-state", "state.json")))
	relayCfg := r.write("config/relay.yaml", fmt.Sprintf(`trustDomain: %s
zone: zone-a
tunnel: {listen: 127.0.0.1:%d}
clients: {listen: 127.0.0.1:%d}
tls: {cert: %s, key: %s, ca: %s}
trust: %s
helloInterval: 300ms
`, trustDomain, tunnelPort, clientsPort, filepath.Join(pki, "relay", "relay.crt"), filepath.Join(pki, "relay", "relay.key"), filepath.Join(pki, "relay", "ca.crt"), trust))
	connectorCfg := filepath.Join(dir, "config", "connector.json")
	r.ok(none, "config", "connector", "--fast", "--trust", trust, "--instance", "connector-1", "--tenant", tenant, "--env", environment, "--site", site,
		"--relay", fmt.Sprintf("127.0.0.1:%d", tunnelPort), "--control-url", fmt.Sprintf("https://127.0.0.1:%d", instancePort),
		"--cert", filepath.Join(pki, "connector", "connector.crt"), "--key", filepath.Join(pki, "connector", "connector.key"), "--ca", filepath.Join(pki, "connector", "ca.crt"),
		"--state-dir", filepath.Join(dir, "connector-state"), "--out", connectorCfg)

	// A broken configuration is refused before anything listens.
	broken := r.write("config/broken.yaml", "trustDomain: stit.test\nlistenn: 127.0.0.1:1\n")
	if out, err := exec.Command(filepath.Join(r.bin, "stit-relay"), "--check", "--config", broken).CombinedOutput(); err == nil || !strings.Contains(string(out), "listenn") {
		t.Fatalf("a misspelled key was accepted: %v %s", err, out)
	}
	for bin, cfg := range map[string]string{"stit-control": controlCfg, "stit-signer": signerCfg, "stit-relay": relayCfg} {
		args := []string{"--check", "--config", cfg}
		if bin == "stit-control" {
			args = append(args, "--dev")
		}
		if out, err := exec.Command(filepath.Join(r.bin, bin), args...).CombinedOutput(); err != nil {
			t.Fatalf("%s --check: %v\n%s", bin, err, out)
		}
	}
	// Without --dev the control plane wants a real identity provider.
	if out, err := exec.Command(filepath.Join(r.bin, "stit-control"), "--check", "--config", controlCfg).CombinedOutput(); err == nil || !strings.Contains(string(out), "auth.oidc") {
		t.Fatalf("stit-control without --dev accepted a configuration without an identity provider: %v %s", err, out)
	}

	// ---- processes ---------------------------------------------------------
	r.start("signer", filepath.Join(r.bin, "stit-signer"), "--config", signerCfg)
	control := r.start("control", filepath.Join(r.bin, "stit-control"), "--dev", "--config", controlCfg)
	relay := r.start("relay", filepath.Join(r.bin, "stit-relay"), "--config", relayCfg)

	caPEM, err := os.ReadFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	controlURL := fmt.Sprintf("https://127.0.0.1:%d", apiPort)
	alive := func(p *proc) {
		select {
		case <-p.done:
			t.Fatalf("%s exited: %v", p.name, p.err)
		default:
		}
	}
	waitFor(t, "the user API", 15*time.Second, func() bool {
		alive(control)
		resp, err := hc.Get(controlURL + "/healthz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	waitFor(t, "the relay", 10*time.Second, func() bool {
		alive(relay)
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", clientsPort), time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})
	// The API is not open to whoever asks.
	if resp, err := hc.Get(controlURL + "/v1/me"); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated request was not refused: %v %v", resp, err)
	}
	r.start("connector", connector, "--config", connectorCfg)

	// ---- sign-in -----------------------------------------------------------
	for _, u := range []string{"olga", "vera", "oto", "mila"} {
		out := r.ok(home(u), "login", "--control", controlURL, "--trust", trust, "--user", u)
		if !strings.Contains(out, "signed in as "+u+" of "+tenant) {
			t.Fatalf("login of %s: %s", u, out)
		}
		if m := mode(t, filepath.Join(home(u), "token")); m != 0o600 {
			t.Fatalf("the token of %s has mode %o", u, m)
		}
	}
	if res := r.stit(filepath.Join(dir, "users", "nobody"), "login", "--control", controlURL, "--trust", trust, "--user", "nobody"); res.code == 0 {
		t.Fatal("an unknown user signed in")
	}

	// ---- policy: propose, approve, release ---------------------------------
	src := string(examples.Workshop("target"))
	if !destLine.MatchString(src) {
		t.Fatal("the example policy changed: orders-db has another destination")
	}
	policy := r.write("policy/workshop.yaml", destLine.ReplaceAllString(src, "${1}"+dest.addr)+fmt.Sprintf(`
---
apiVersion: stit/v1
kind: Service
metadata: {tenant: %[1]s, environment: %[2]s, name: names}
spec:
  owner: team-platform
  site: belgrade-dc
  protocol: udp
  destination: %[3]s
  exposure: private
  classification: internal
---
apiVersion: stit/v1
kind: AccessPolicy
metadata: {tenant: %[1]s, environment: %[2]s, name: dba-names}
spec:
  service: names
  principals: ["group:dba"]
  purposes: [maintenance]
  requireDevice: true
  maxSessionSeconds: 1800
  onDependencyFailure: deny
`, tenant, environment, udpDest))
	if out := r.ok(home("olga"), "policy", "validate", policy); !strings.Contains(out, "valid: sha256:") {
		t.Fatalf("validate: %s", out)
	}
	if out := r.ok(none, "policy", "validate", "--offline", "--tenant", tenant, policy); !strings.Contains(out, "valid: sha256:") {
		t.Fatalf("offline validate: %s", out)
	}
	var proposed struct {
		Number int64  `json:"number"`
		Hash   string `json:"hash"`
	}
	if err := json.Unmarshal([]byte(r.ok(home("olga"), "policy", "propose", "--json", "--summary", "smoke", policy)), &proposed); err != nil || proposed.Number != 1 || proposed.Hash == "" {
		t.Fatalf("propose: %+v %v", proposed, err)
	}
	// Roles hold: the author cannot approve, a DBA cannot release, and an
	// unapproved revision is not released.
	if res := r.stit(home("olga"), "approve", "policy", "1", "--hash", proposed.Hash); res.code == 0 {
		t.Fatal("the author approved their own revision")
	}
	if res := r.stit(home("oto"), "policy", "release", "1"); res.code == 0 || !strings.Contains(res.stderr, "approval_required") {
		t.Fatalf("an unapproved revision was released: %d %s", res.code, res.stderr)
	}
	if res := r.stit(home("vera"), "approve", "policy", "1", "--hash", "sha256:"+strings.Repeat("0", 64)); res.code == 0 || !strings.Contains(res.stderr, "hash_mismatch") {
		t.Fatalf("an approval of another hash was accepted: %d %s", res.code, res.stderr)
	}
	r.ok(home("vera"), "approve", "policy", "1", "--hash", proposed.Hash, "--comment", "reviewed")
	if res := r.stit(home("mila"), "policy", "release", "1"); res.code == 0 {
		t.Fatal("somebody without the operator role released a policy")
	}
	// A release goes to the instances known when it starts: wait for the
	// connector's first report.
	if out := r.ok(home("oto"), "instances", "list", "--wait", "1", "--timeout", "30s"); !strings.Contains(out, "connector-1") {
		t.Fatalf("instances: %s", out)
	}
	// The release is cosigned by the separate signer process and confirmed
	// by the real connector.
	if out := r.ok(home("oto"), "policy", "release", "1", "--hash", proposed.Hash, "--wait", "60s"); !strings.Contains(out, "completed on 1 instances") {
		t.Fatalf("release: %s", out)
	}

	// ---- private access ----------------------------------------------------
	// Without a registered device the policy denies.
	if res := r.stit(home("mila"), "connect", "orders-db", "-L", fmt.Sprint(localPort), "--purpose", "maintenance"); res.code != 1 || !strings.Contains(res.stderr, "denied") {
		t.Fatalf("access without a registered device: exit %d %s", res.code, res.stderr)
	}
	r.ok(home("mila"), "device", "register", "--name", "mila-laptop")
	// A service the user has no rule for stays closed.
	if res := r.stit(home("mila"), "connect", "admin-ssh", "-L", fmt.Sprint(localPort), "--purpose", "maintenance"); res.code != 1 || !strings.Contains(res.stderr, "denied") {
		t.Fatalf("access to a service without a rule: exit %d %s", res.code, res.stderr)
	}
	if n := dest.accepted.Load(); n != 0 {
		t.Fatalf("the destination saw %d connections before any session", n)
	}

	fwd := exec.Command(filepath.Join(r.bin, "stit"), "connect", "orders-db", "-L", fmt.Sprint(localPort), "--purpose", "maintenance", "--watch", "300ms")
	fwd.Env = append(os.Environ(), "STIT_HOME="+home("mila"), "STIT_TOKEN=", "STIT_CONTROL=")
	fwdOut, err := fwd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var fwdErr bytes.Buffer
	fwd.Stderr = &fwdErr
	if err := fwd.Start(); err != nil {
		t.Fatal(err)
	}
	fwdDone := make(chan error, 1)
	ready := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(fwdOut)
		if sc.Scan() {
			ready <- sc.Text()
		}
		io.Copy(io.Discard, fwdOut)
		fwdDone <- fwd.Wait()
	}()
	t.Cleanup(func() {
		fwd.Process.Kill()
		if t.Failed() {
			t.Logf("---- stit connect stderr ----\n%s", fwdErr.String())
		}
	})
	local := fmt.Sprintf("127.0.0.1:%d", localPort)
	select {
	case line := <-ready:
		if want := "forwarding " + local + " -> orders-db"; line != want {
			t.Fatalf("forwarder said %q, want %q", line, want)
		}
	case err := <-fwdDone:
		t.Fatalf("the forwarder exited before forwarding: %v\n%s", err, fwdErr.String())
	case <-time.After(20 * time.Second):
		t.Fatal("the forwarder did not start")
	}

	// 200 kB through local port -> relay -> connector -> destination and back.
	conn, err := net.DialTimeout("tcp", local, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := bytes.Repeat([]byte("stit smoke "), 20000)
	go conn.Write(msg)
	got := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo through the tunnel: %v", err)
	}
	if n := dest.accepted.Load(); n != 1 {
		t.Fatalf("the destination saw %d connections, want 1", n)
	}

	// ---- revocation --------------------------------------------------------
	var sessions struct {
		Sessions []struct {
			ID, State, Subject, Service string
		} `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(r.ok(home("oto"), "sessions", "list", "--state", "active", "--json")), &sessions); err != nil || len(sessions.Sessions) != 1 {
		t.Fatalf("active sessions: %+v %v", sessions, err)
	}
	ses := sessions.Sessions[0]
	if ses.Subject != "mila" || ses.Service != "orders-db" {
		t.Fatalf("unexpected session %+v", ses)
	}
	if out := r.ok(home("oto"), "revoke", "session", ses.ID, "--reason", "smoke test", "--wait", "15s"); !strings.Contains(out, "confirmed by all 1 enforcement points") {
		t.Fatalf("revoke: %s", out)
	}
	// The connector cuts the open flow...
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("the flow of a revoked session still delivered %d bytes", n)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the flow of a revoked session stayed open")
	}
	// ...and the forwarder ends by itself, saying why.
	select {
	case err := <-fwdDone:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 3 {
			t.Fatalf("the forwarder ended with %v, want exit code 3\n%s", err, fwdErr.String())
		}
		if !strings.Contains(fwdErr.String(), "revoked") {
			t.Fatalf("the forwarder did not say why it stopped: %s", fwdErr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("the forwarder survived the revocation of its session\n%s", fwdErr.String())
	}
	if c, err := net.DialTimeout("tcp", local, time.Second); err == nil {
		c.Close()
		t.Fatal("the local port is still open after the forwarder ended")
	}
	if n := dest.accepted.Load(); n != 1 {
		t.Fatalf("the destination saw %d connections in the end, want 1", n)
	}

	// ---- a service over UDP --------------------------------------------------
	udpForward(t, r, home("mila"), localPort)

	// ---- audit ---------------------------------------------------------------
	r.ok(home("oto"), "audit", "checkpoint")
	if out := r.ok(home("oto"), "audit", "verify"); !strings.Contains(out, "the audit trail verifies") || strings.Contains(out, "no audit anchor") {
		t.Fatalf("audit verify: %s", out)
	}
	if res := r.stit(home("mila"), "audit", "verify"); res.code == 0 {
		t.Fatal("somebody without an administrative role read the audit verification")
	}

	// ---- shutdown ------------------------------------------------------------
	for _, p := range []*proc{control, relay} {
		if !p.stop(12 * time.Second) {
			t.Fatalf("%s did not stop on SIGTERM", p.name)
		}
		if p.err != nil {
			t.Fatalf("%s exited with %v after SIGTERM", p.name, p.err)
		}
	}
}
