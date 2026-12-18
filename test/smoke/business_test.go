package smoke

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/jose"
)

// tempDatabase creates an empty database next to the one baseURL names and
// drops it when the test ends. Migrations are left to the binaries.
func tempDatabase(t *testing.T, baseURL string) string {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	var suffix [6]byte
	rand.Read(suffix[:])
	name := "stit_smoke_" + hex.EncodeToString(suffix[:])
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, baseURL)
	if err != nil {
		t.Fatalf("STIT_TEST_DATABASE_URL: %v", err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(ctx, baseURL)
		if err != nil {
			return
		}
		defer c.Close(ctx)
		c.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u.Path = "/" + name
	return u.String()
}

// postJSON sends body as JSON and decodes a JSON answer, if there is one.
func postJSON(t *testing.T, hc *http.Client, url string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	raw, ok := body.([]byte)
	if !ok {
		raw, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestGatewayAndBroker starts the control plane, the signer, the public
// gateway and the orders broker as processes and checks that each enforces
// the released policy: the gateway forwards a declared route and nothing
// else, the broker executes an operation only for a grant the control plane
// issued to this application for this customer.
//
// With STIT_TEST_DATABASE_URL set, the control plane and the broker use
// PostgreSQL (two fresh databases, migrated by the binaries, the broker's
// seeded with `stit-broker seed`); otherwise both use the in-memory store
// and the broker has no orders to return.
func TestGatewayAndBroker(t *testing.T) {
	if testing.Short() {
		t.Skip("the smoke test builds and starts the binaries; skipped with -short")
	}
	dir := t.TempDir()
	r := newRig(t, dir)
	pki, keysDir := filepath.Join(dir, "pki"), filepath.Join(dir, "keys")
	none := filepath.Join(dir, "no-home")
	home := func(user string) string { return filepath.Join(dir, "users", user) }

	r.ok(none, "ca", "init", "--dir", filepath.Join(pki, "ca"), "--trust-domain", trustDomain)
	issue := func(out string, args ...string) {
		r.ok(none, append([]string{"ca", "issue", "--ca-dir", filepath.Join(pki, "ca"), "--out", filepath.Join(pki, out), "--ttl", "2h"}, args...)...)
	}
	scope := []string{"--tenant", tenant, "--env", environment}
	issue("control", "--role", "control", "--host", "127.0.0.1")
	issue("signer", "--role", "signer", "--name", "policy", "--host", "127.0.0.1")
	issue("gateway", append([]string{"--role", "gateway", "--name", "gateway-1"}, scope...)...)
	issue("broker", append([]string{"--role", "broker", "--name", "orders-broker", "--host", "127.0.0.1"}, scope...)...)
	issue("egress", append([]string{"--role", "gateway", "--name", "egress-1"}, scope...)...)
	issue("shop-web", append([]string{"--role", "workload", "--name", "shop-web"}, scope...)...)
	issue("other", append([]string{"--role", "workload", "--name", "reporting"}, scope...)...)
	caCert := filepath.Join(pki, "ca", "ca.crt")
	r.ok(none, "keys", "generate", "--dir", keysDir, "--trust-domain", trustDomain, "--ca", caCert)
	trust := filepath.Join(keysDir, "trust.json")
	for _, u := range []string{"olga", "vera", "oto"} {
		r.ok(home(u), "device", "init")
	}
	veraKey := strings.TrimSpace(r.ok(home("vera"), "device", "pubkey"))

	// ---- stores ------------------------------------------------------------
	controlStore, brokerStore := "store: {driver: memory}", "store: {driver: memory}"
	var controlEnv, brokerEnv []string
	pg := os.Getenv("STIT_TEST_DATABASE_URL")
	if pg != "" {
		controlStore, brokerStore = "store: {driver: postgres}", "store: {driver: postgres}"
		controlEnv = []string{"STIT_DATABASE_URL=" + tempDatabase(t, pg)}
		brokerEnv = []string{"STIT_BROKER_DATABASE_URL=" + tempDatabase(t, pg)}
	} else {
		t.Log("STIT_TEST_DATABASE_URL is not set: using the in-memory stores")
	}

	// ---- the application behind the gateway ----------------------------------
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "shop %s %s", req.Method, req.URL.Path)
	}))
	t.Cleanup(backend.Close)

	// ---- configuration -------------------------------------------------------
	ports := freePorts(t, 9)
	apiPort, instancePort, signerPort, gatewayPort, brokerPort, gatewayHealth, brokerHealth := ports[0], ports[1], ports[2], ports[3], ports[4], ports[5], ports[6]
	egressPort, egressHealth := ports[7], ports[8]
	certs := func(d, base string) string {
		return fmt.Sprintf("{cert: %s, key: %s, ca: %s}", filepath.Join(pki, d, base+".crt"), filepath.Join(pki, d, base+".key"), filepath.Join(pki, d, "ca.crt"))
	}
	controlCfg := r.write("config/control.yaml", fmt.Sprintf(`trustDomain: %s
issuer: stit-control
%s
keys: {dir: %s}
api:
  listen: 127.0.0.1:%d
  tls: {cert: %s, key: %s}
instance:
  listen: 127.0.0.1:%d
  tls: %s
signer: {url: "https://127.0.0.1:%d", name: policy}
tenants:
  - {name: %s, environments: [%s]}
audit: {anchorDir: %s, checkpointInterval: 1s}
outbox: {sink: log, interval: 500ms}
rollout: {tickInterval: 200ms}
health: {listen: "127.0.0.1:0"}
`, trustDomain, controlStore, filepath.Join(keysDir, "control"), apiPort,
		filepath.Join(pki, "control", "control.crt"), filepath.Join(pki, "control", "control.key"), instancePort, certs("control", "control"),
		signerPort, tenant, environment, filepath.Join(dir, "anchor")))
	signerCfg := r.write("config/signer.yaml", fmt.Sprintf(`trustDomain: %s
listen: 127.0.0.1:%d
tls: %s
keyDir: %s
controlKeysFile: %s
approvers:
  vera: ["%s"]
statePath: %s
`, trustDomain, signerPort, certs("signer", "signer"), filepath.Join(keysDir, "signer"), filepath.Join(keysDir, "signer", "control-keys.json"), veraKey, filepath.Join(dir, "signer-state", "state.json")))
	point := func(name, d, base string) string {
		return fmt.Sprintf(`trustDomain: %s
tenant: %s
environment: %s
name: %s
identity: %s
control: {url: "https://127.0.0.1:%d"}
trust: %s
stateDir: %s
syncWaitSeconds: 2
`, trustDomain, tenant, environment, name, certs(d, base), instancePort, trust, filepath.Join(dir, "state", name))
	}
	gatewayCfg := r.write("config/gateway.yaml", point("gateway-1", "gateway", "gateway")+fmt.Sprintf(`listen: 127.0.0.1:%d
backends:
  shop-web: {url: "%s"}
health: {listen: "127.0.0.1:%d"}
`, gatewayPort, backend.URL, gatewayHealth))
	// The egress proxy as a sidecar of shop-web.
	egressCfg := r.write("config/egress.yaml", point("egress-1", "egress", "gateway")+fmt.Sprintf(`listen: 127.0.0.1:%d
workload: shop-web
health: {listen: "127.0.0.1:%d"}
`, egressPort, egressHealth))
	brokerCfg := r.write("config/broker.yaml", point("orders-broker", "broker", "broker")+fmt.Sprintf(`domain: orders
listen: 127.0.0.1:%d
%s
health: {listen: "127.0.0.1:%d"}
`, brokerPort, brokerStore, brokerHealth))

	withEnv := func(cmd *exec.Cmd, env []string) *exec.Cmd {
		cmd.Env = append(os.Environ(), env...)
		return cmd
	}
	for bin, cfg := range map[string]string{"stit-signer": signerCfg, "stit-gateway": gatewayCfg, "stit-egress": egressCfg} {
		if out, ok := r.check(bin, "--config", cfg); !ok {
			t.Fatalf("%s --check: %s", bin, out)
		}
	}
	if out, err := withEnv(exec.Command(filepath.Join(r.bin, "stit-broker"), "--check", "--config", brokerCfg), brokerEnv).CombinedOutput(); err != nil {
		t.Fatalf("stit-broker --check: %v\n%s", err, out)
	}
	if pg != "" {
		// The database URL is a secret: it comes from the environment, and a
		// configuration without it is refused.
		if out, ok := r.check("stit-broker", "--config", brokerCfg); ok || !strings.Contains(out, "STIT_BROKER_DATABASE_URL") {
			t.Fatalf("a PostgreSQL broker without a database URL was accepted: %s", out)
		}
		if out, err := withEnv(exec.Command(filepath.Join(r.bin, "stit-control"), "--dev", "--config", controlCfg, "migrate"), controlEnv).CombinedOutput(); err != nil {
			t.Fatalf("stit-control migrate: %v\n%s", err, out)
		}
		// Neither service migrates at start here (store.migrate is off):
		// the schema comes from the migrate subcommands, as a deployment
		// job would run them.
		if out, err := withEnv(exec.Command(filepath.Join(r.bin, "stit-broker"), "--config", brokerCfg, "migrate"), brokerEnv).CombinedOutput(); err != nil {
			t.Fatalf("stit-broker migrate: %v\n%s", err, out)
		}
		if out, err := withEnv(exec.Command(filepath.Join(r.bin, "stit-broker"), "--config", brokerCfg, "seed"), brokerEnv).CombinedOutput(); err != nil {
			t.Fatalf("stit-broker seed: %v\n%s", err, out)
		}
	}

	// ---- processes -------------------------------------------------------------
	r.start("signer", filepath.Join(r.bin, "stit-signer"), "--config", signerCfg)
	control := r.startEnv("control", controlEnv, filepath.Join(r.bin, "stit-control"), "--dev", "--config", controlCfg)
	gateway := r.start("gateway", filepath.Join(r.bin, "stit-gateway"), "--config", gatewayCfg)
	egressProc := r.start("egress", filepath.Join(r.bin, "stit-egress"), "--config", egressCfg)
	broker := r.startEnv("broker", brokerEnv, filepath.Join(r.bin, "stit-broker"), "--config", brokerCfg)

	public := r.httpsClient(caCert, "", "")
	controlURL := fmt.Sprintf("https://127.0.0.1:%d", apiPort)
	r.waitOK(public, controlURL+"/healthz", control, 20*time.Second)
	plain := &http.Client{Timeout: 5 * time.Second}
	gatewayHealthURL := fmt.Sprintf("http://127.0.0.1:%d", gatewayHealth)
	brokerHealthURL := fmt.Sprintf("http://127.0.0.1:%d", brokerHealth)
	r.waitOK(plain, gatewayHealthURL+"/healthz", gateway, 10*time.Second)
	r.waitOK(plain, brokerHealthURL+"/healthz", broker, 10*time.Second)
	egressHealthURL := fmt.Sprintf("http://127.0.0.1:%d", egressHealth)
	r.waitOK(plain, egressHealthURL+"/healthz", egressProc, 10*time.Second)
	// The workload's own requests, through its sidecar proxy.
	egressURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", egressPort))
	viaProxy := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(egressURL)}}
	out := func(method, target string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, target, strings.NewReader("{}"))
		resp, err := viaProxy.Do(req)
		if err != nil {
			t.Fatalf("%s %s through the egress proxy: %v", method, target, err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Stit-Reason")
	}
	// Without a policy nothing leaves.
	if code, reason := out("POST", "http://api.payments.example:443/v1/charges"); code != http.StatusServiceUnavailable || reason != "no_policy" {
		t.Fatalf("egress without policy: %d %q", code, reason)
	}

	gatewayURL := fmt.Sprintf("http://127.0.0.1:%d", gatewayPort)
	get := func(host, path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, gatewayURL+path, nil)
		req.Host = host
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// The container health check: the binary probes its own health listener.
	if out, err := exec.Command(filepath.Join(r.bin, "stit-gateway"), "--probe", gatewayHealthURL+"/healthz").CombinedOutput(); err != nil {
		t.Fatalf("--probe of a live gateway: %v %s", err, out)
	}
	if out, err := exec.Command(filepath.Join(r.bin, "stit-gateway"), "--probe", gatewayHealthURL+"/readyz").CombinedOutput(); err == nil || !strings.Contains(string(out), "503") {
		t.Fatalf("--probe of a gateway without policy: %v %s", err, out)
	}
	// Before any policy is released the gateway is alive, not ready, and
	// forwards nothing.
	if resp, err := plain.Get(gatewayHealthURL + "/readyz"); err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("a gateway without policy reports ready: %v %v", resp, err)
	}
	if code, body := get("shop.workshop.example", "/"); code/100 == 2 || strings.Contains(body, "shop GET") {
		t.Fatalf("a gateway without policy forwarded: %d %s", code, body)
	}

	// ---- release the example policy ----------------------------------------
	for _, u := range []string{"olga", "vera", "oto", "c-77", "c-88"} {
		r.ok(home(u), "login", "--control", controlURL, "--trust", trust, "--user", u)
	}
	policy := r.write("policy/workshop.yaml", string(examples.Workshop("target")))
	r.ok(home("olga"), "policy", "propose", "--summary", "smoke", policy)
	r.ok(home("vera"), "approve", "policy", "1", "--yes")
	// A release goes to the instances known when it starts.
	if out := r.ok(home("oto"), "instances", "list", "--wait", "3", "--timeout", "30s"); !strings.Contains(out, "gateway-1") || !strings.Contains(out, "orders-broker") || !strings.Contains(out, "egress-1") {
		t.Fatalf("instances: %s", out)
	}
	if out := r.ok(home("oto"), "policy", "release", "1", "--wait", "60s"); !strings.Contains(out, "completed on 3 instances") {
		t.Fatalf("release: %s", out)
	}
	r.waitOK(plain, gatewayHealthURL+"/readyz", gateway, 15*time.Second)
	r.waitOK(plain, brokerHealthURL+"/readyz", broker, 15*time.Second)
	r.waitOK(plain, egressHealthURL+"/readyz", egressProc, 15*time.Second)
	// Every service exposes Prometheus metrics on its health listener.
	for name, u := range map[string]string{"gateway": gatewayHealthURL, "broker": brokerHealthURL, "egress": egressHealthURL} {
		resp, err := plain.Get(u + "/metrics")
		if err != nil {
			t.Fatalf("%s metrics: %v", name, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "stit_ready 1\n") || !strings.Contains(string(body), "stit_build_info{version=") {
			t.Fatalf("%s metrics: %d %s", name, resp.StatusCode, body)
		}
	}

	// ---- egress ----------------------------------------------------------------
	// A destination nobody named is refused before anything is resolved; a
	// named one gets as far as the proxy's own resolver (.example does not
	// resolve). Methods, paths and final addresses are tested against a
	// controlled resolver in internal/egress.
	for _, c := range []struct {
		method, target string
		code           int
		reason         string
	}{
		{"GET", "http://exfil.example/upload", http.StatusForbidden, "egress_not_allowed"},
		{"GET", "http://169.254.169.254/latest/meta-data/", http.StatusForbidden, "egress_destination_protected"},
		{"POST", "http://api.payments.example:443/v1/charges", http.StatusBadGateway, "name_not_resolved"},
	} {
		if code, reason := out(c.method, c.target); code != c.code || reason != c.reason {
			t.Fatalf("egress %s %s: %d %q, want %d %q", c.method, c.target, code, reason, c.code, c.reason)
		}
	}

	// ---- gateway ---------------------------------------------------------------
	if code, body := get("shop.workshop.example", "/"); code != http.StatusOK || body != "shop GET /" {
		t.Fatalf("declared route: %d %q", code, body)
	}
	if code, body := get("shop.workshop.example", "/products/AB-12"); code != http.StatusOK || body != "shop GET /products/AB-12" {
		t.Fatalf("declared template route: %d %q", code, body)
	}
	// What is not declared does not reach the application.
	for _, c := range [][2]string{{"shop.workshop.example", "/admin"}, {"shop.workshop.example", "/products/a/b"}, {"other.example", "/"}} {
		if code, body := get(c[0], c[1]); code/100 == 2 || strings.Contains(body, "shop GET") {
			t.Fatalf("undeclared %s%s was forwarded: %d %s", c[0], c[1], code, body)
		}
	}
	// A route for signed-in customers is refused without a session.
	if code, body := get("shop.workshop.example", "/orders/o-1001"); code != http.StatusUnauthorized && code != http.StatusForbidden || strings.Contains(body, "shop GET") {
		t.Fatalf("an authenticated route answered an anonymous request: %d %s", code, body)
	}

	// ---- broker ----------------------------------------------------------------
	token := func(user string) string {
		raw, err := os.ReadFile(filepath.Join(home(user), "token"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	instanceURL := fmt.Sprintf("https://127.0.0.1:%d", instancePort)
	brokerURL := fmt.Sprintf("https://127.0.0.1:%d", brokerPort)
	shop := r.httpsClient(caCert, filepath.Join(pki, "shop-web"), "workload")
	other := r.httpsClient(caCert, filepath.Join(pki, "other"), "workload")
	post := func(hc *http.Client, url string, body any, headers map[string]string) (int, map[string]any) {
		t.Helper()
		return postJSON(t, hc, url, body, headers)
	}
	code := func(m map[string]any) string {
		e, _ := m["error"].(map[string]any)
		c, _ := e["code"].(string)
		return c
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	jwk := jose.NewJWK(key.Public().(ed25519.PublicKey))
	authorize := func(hc *http.Client, user, order string) (int, map[string]any) {
		return post(hc, instanceURL+"/v1/operations/order.read/authorize",
			map[string]any{"subjectToken": token(user), "resource": map[string]string{"type": "order", "id": order}, "jwk": jwk}, nil)
	}
	read := func(hc *http.Client, order, g, proof string) (int, map[string]any) {
		return post(hc, brokerURL+"/v1/operations/order.read", map[string]any{"resource": map[string]string{"type": "order", "id": order}},
			map[string]string{"Stit-Grant": g, "Stit-Proof": proof})
	}

	// The instance API and the broker talk to certificate holders only.
	if _, err := public.Get(instanceURL + "/healthz"); err == nil {
		t.Fatal("the instance API accepted a caller without a certificate")
	}
	if _, err := public.Get(brokerURL + "/healthz"); err == nil {
		t.Fatal("the broker accepted a caller without a certificate")
	}
	// No grant, no operation.
	if status, body := read(shop, "o-1001", "", ""); status/100 == 2 {
		t.Fatalf("the broker executed without a grant: %d %v", status, body)
	}
	// An application without a rule for the operation gets no grant.
	if status, body := authorize(other, "c-77", "o-1001"); status/100 == 2 {
		t.Fatalf("an application without a rule got a grant: %d %v", status, body)
	}

	status, body := authorize(shop, "c-77", "o-1001")
	g, _ := body["grant"].(string)
	audience, _ := body["audience"].(string)
	if status != http.StatusOK || g == "" || audience != "orders-broker" {
		t.Fatalf("authorize: %d %v", status, body)
	}
	prove := func(g string, k ed25519.PrivateKey) string {
		p, err := grant.Prove(g, audience, k, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The grant is bound to the key and to the application it was issued to.
	_, thief, _ := ed25519.GenerateKey(rand.Reader)
	if status, body := read(shop, "o-1001", g, prove(g, thief)); status/100 == 2 {
		t.Fatalf("the broker accepted a proof made with another key: %d %v", status, body)
	}
	if status, body := read(other, "o-1001", g, prove(g, key)); status/100 == 2 {
		t.Fatalf("the broker accepted the grant from another application: %d %v", status, body)
	}
	// ...and to the object.
	if status, body := read(shop, "o-2001", g, prove(g, key)); status/100 == 2 {
		t.Fatalf("the broker read another order with the grant: %d %v", status, body)
	}

	status, body = read(shop, "o-1001", g, prove(g, key))
	if pg == "" {
		// No database, no orders: the grant verified, the object is missing.
		if status/100 == 2 || code(body) == "" || code(body) == "grant_invalid" {
			t.Fatalf("order.read on an empty store: %d %v", status, body)
		}
	} else {
		row, _ := body["result"].(map[string]any)
		if status != http.StatusOK || row["order_id"] != "o-1001" || row["status"] != "paid" {
			t.Fatalf("order.read: %d %v", status, body)
		}
		// Only the declared fields leave the broker.
		for _, secret := range []string{"email", "address", "card_last4", "internal_note", "margin", "owner"} {
			if _, ok := row[secret]; ok {
				t.Fatalf("the result carries %s: %v", secret, row)
			}
		}
		// Single use.
		if status, body := read(shop, "o-1001", g, prove(g, key)); status/100 == 2 {
			t.Fatalf("the grant was accepted twice: %d %v", status, body)
		}
		// Another customer's order: the object decides, in the broker.
		status, body = authorize(shop, "c-77", "o-2001")
		if g2, _ := body["grant"].(string); status == http.StatusOK && g2 != "" {
			if status, body := read(shop, "o-2001", g2, prove(g2, key)); status/100 == 2 {
				t.Fatalf("c-77 read the order of c-88: %d %v", status, body)
			}
		}
	}

	// ---- audit and shutdown ------------------------------------------------------
	r.ok(home("oto"), "audit", "checkpoint")
	if out := r.ok(home("oto"), "audit", "verify"); !strings.Contains(out, "the audit trail verifies") {
		t.Fatalf("audit verify: %s", out)
	}
	if pg != "" {
		// The same verification without the API: database, anchor, trust file.
		u := strings.TrimPrefix(controlEnv[0], "STIT_DATABASE_URL=")
		if out := r.ok(none, "audit", "verify", "--offline", "--database-url", u, "--anchor-dir", filepath.Join(dir, "anchor"), "--trust", trust, "--tenant", tenant); !strings.Contains(out, "the audit trail verifies") {
			t.Fatalf("offline audit verify: %s", out)
		}
	}
	for _, p := range []*proc{gateway, broker, control} {
		if !p.stop(12 * time.Second) {
			t.Fatalf("%s did not stop on SIGTERM", p.name)
		}
		if p.err != nil {
			t.Fatalf("%s exited with %v after SIGTERM", p.name, p.err)
		}
	}
}
