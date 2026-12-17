package smoke

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/jose"
)

// TestLicensing runs the licensing domain as its four processes - payment
// ledger, licence broker, isolated licence signer and the control plane with
// its own signer - and issues one licence for one confirmed payment:
//
//	payment provider -> ledger           (provider's signature)
//	shop-web -> control plane            (grant for license.issue)
//	shop-web -> licence broker           (grant + proof, mutual TLS)
//	licence broker -> licence signer     (only this broker is answered)
//
// The ledger and the broker share a database, so the test needs PostgreSQL
// (STIT_TEST_DATABASE_URL) and is skipped without it.
func TestLicensing(t *testing.T) {
	if testing.Short() {
		t.Skip("the smoke test builds and starts the binaries; skipped with -short")
	}
	pg := os.Getenv("STIT_TEST_DATABASE_URL")
	if pg == "" {
		t.Skip("STIT_TEST_DATABASE_URL is not set: the ledger and the licence broker are separate processes and need a shared database")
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
	issue("license-signer", "--role", "signer", "--name", "license", "--host", "127.0.0.1")
	issue("license-broker", append([]string{"--role", "broker", "--name", "license-broker", "--host", "127.0.0.1"}, scope...)...)
	issue("orders-broker", append([]string{"--role", "broker", "--name", "orders-broker"}, scope...)...)
	issue("ledger", append([]string{"--role", "broker", "--name", "payment-ledger", "--host", "127.0.0.1"}, scope...)...)
	issue("shop-web", append([]string{"--role", "workload", "--name", "shop-web"}, scope...)...)
	caCert := filepath.Join(pki, "ca", "ca.crt")
	out := r.ok(none, "keys", "generate", "--dir", keysDir, "--trust-domain", trustDomain, "--ca", caCert, "--licensing")
	if !strings.Contains(out, "licence signer key") {
		t.Fatalf("keys generate --licensing: %s", out)
	}
	// The entitlement key is with the licence signer only.
	for _, elsewhere := range []string{"control/entitle.key", "ledger/entitle.key", "signer/entitle.key"} {
		if _, err := os.Stat(filepath.Join(keysDir, elsewhere)); err == nil {
			t.Fatalf("%s exists", elsewhere)
		}
	}
	trust := filepath.Join(keysDir, "trust.json")
	for _, u := range []string{"olga", "vera", "oto"} {
		r.ok(home(u), "device", "init")
	}
	veraKey := strings.TrimSpace(r.ok(home("vera"), "device", "pubkey"))

	licenseDB := tempDatabase(t, pg) // ledger + licence broker
	journalDB := tempDatabase(t, pg) // the signer's own memory
	const providerSecret = "smoke-provider-secret-0123456789"
	brokerEnv := []string{"STIT_BROKER_DATABASE_URL=" + licenseDB}
	ledgerEnv := []string{"STIT_BROKER_DATABASE_URL=" + licenseDB, "STIT_PROVIDER_SECRET=" + providerSecret}
	signerEnv := []string{"STIT_LICENSE_DATABASE_URL=" + journalDB}

	ports := freePorts(t, 7)
	apiPort, instancePort, signerPort, brokerPort, ledgerPort, licSignerPort, brokerHealth := ports[0], ports[1], ports[2], ports[3], ports[4], ports[5], ports[6]
	certs := func(d, base string) string {
		return fmt.Sprintf("{cert: %s, key: %s, ca: %s}", filepath.Join(pki, d, base+".crt"), filepath.Join(pki, d, base+".key"), filepath.Join(pki, d, "ca.crt"))
	}
	controlCfg := r.write("config/control.yaml", fmt.Sprintf(`trustDomain: %s
issuer: stit-control
store: {driver: memory}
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
rollout: {tickInterval: 200ms}
`, trustDomain, filepath.Join(keysDir, "control"), apiPort, filepath.Join(pki, "control", "control.crt"), filepath.Join(pki, "control", "control.key"),
		instancePort, certs("control", "control"), signerPort, tenant, environment))
	signerCfg := r.write("config/signer.yaml", fmt.Sprintf(`trustDomain: %s
listen: 127.0.0.1:%d
tls: %s
keyDir: %s
controlKeysFile: %s
approvers:
  vera: ["%s"]
statePath: %s
`, trustDomain, signerPort, certs("signer", "signer"), filepath.Join(keysDir, "signer"), filepath.Join(keysDir, "signer", "control-keys.json"), veraKey, filepath.Join(dir, "signer-state", "state.json")))
	brokerCfg := r.write("config/license-broker.yaml", fmt.Sprintf(`trustDomain: %s
tenant: %s
environment: %s
name: license-broker
identity: %s
control: {url: "https://127.0.0.1:%d"}
trust: %s
stateDir: %s
syncWaitSeconds: 2
domain: licensing
listen: 127.0.0.1:%d
store: {driver: postgres, migrate: true}
licensing:
  signer: {url: "https://127.0.0.1:%d", name: license}
  reconcileInterval: 1s
health: {listen: "127.0.0.1:%d"}
`, trustDomain, tenant, environment, certs("license-broker", "broker"), instancePort, trust, filepath.Join(dir, "state", "license-broker"), brokerPort, licSignerPort, brokerHealth))
	ledgerCfg := r.write("config/ledger.yaml", fmt.Sprintf(`trustDomain: %s
tenant: %s
environment: %s
name: payment-ledger
identity: %s
domain: ledger
listen: 127.0.0.1:%d
store: {driver: postgres}
ledger: {keyDir: %s}
`, trustDomain, tenant, environment, certs("ledger", "broker"), ledgerPort, filepath.Join(keysDir, "ledger")))
	licSignerCfg := r.write("config/license-signer.yaml", fmt.Sprintf(`trustDomain: %s
listen: 127.0.0.1:%d
tls: %s
keyDir: %s
ledgerKeysFile: %s
catalog:
  motoflasher-pro: [use]
  motoflasher-basic: [use]
journal: {driver: postgres}
allow:
  - spiffe://%s/tenant/%s/env/%s/broker/license-broker
`, trustDomain, licSignerPort, certs("license-signer", "signer"), filepath.Join(keysDir, "license-signer"), filepath.Join(keysDir, "license-signer", "ledger-keys.json"), trustDomain, tenant, environment))

	command := func(env []string, bin string, args ...string) {
		t.Helper()
		cmd := exec.Command(filepath.Join(r.bin, bin), args...)
		cmd.Env = append(os.Environ(), env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", bin, strings.Join(args, " "), err, out)
		}
	}
	command(brokerEnv, "stit-broker", "--check", "--config", brokerCfg)
	command(ledgerEnv, "stit-broker", "--check", "--config", ledgerCfg)
	command(signerEnv, "stit-license-signer", "--check", "--config", licSignerCfg)
	// The provider's secret comes from the environment; without it the
	// ledger does not start.
	if out, ok := r.check("stit-broker", "--config", ledgerCfg); ok || !strings.Contains(out, "STIT_PROVIDER_SECRET") {
		t.Fatalf("a ledger without the provider secret was accepted: %s", out)
	}
	command(signerEnv, "stit-license-signer", "--config", licSignerCfg, "migrate")
	command(brokerEnv, "stit-broker", "--config", brokerCfg, "seed")
	command(brokerEnv, "stit-broker", "--config", brokerCfg, "seed") // again: nothing changes, no error

	r.start("signer", filepath.Join(r.bin, "stit-signer"), "--config", signerCfg)
	control := r.start("control", filepath.Join(r.bin, "stit-control"), "--dev", "--config", controlCfg)
	licSigner := r.startEnv("license-signer", signerEnv, filepath.Join(r.bin, "stit-license-signer"), "--config", licSignerCfg)
	ledger := r.startEnv("ledger", ledgerEnv, filepath.Join(r.bin, "stit-broker"), "--config", ledgerCfg)
	lic := r.startEnv("license-broker", brokerEnv, filepath.Join(r.bin, "stit-broker"), "--config", brokerCfg)

	public := r.httpsClient(caCert, "", "")
	plain := &http.Client{Timeout: 5 * time.Second}
	controlURL := fmt.Sprintf("https://127.0.0.1:%d", apiPort)
	instanceURL := fmt.Sprintf("https://127.0.0.1:%d", instancePort)
	ledgerURL := fmt.Sprintf("https://127.0.0.1:%d", ledgerPort)
	brokerURL := fmt.Sprintf("https://127.0.0.1:%d", brokerPort)
	licSignerURL := fmt.Sprintf("https://127.0.0.1:%d", licSignerPort)
	brokerHealthURL := fmt.Sprintf("http://127.0.0.1:%d", brokerHealth)
	r.waitOK(public, controlURL+"/healthz", control, 20*time.Second)
	r.waitOK(public, ledgerURL+"/healthz", ledger, 10*time.Second) // the provider has no certificate of ours
	r.waitOK(plain, brokerHealthURL+"/healthz", lic, 10*time.Second)
	shop := r.httpsClient(caCert, filepath.Join(pki, "shop-web"), "workload")
	asLicenseBroker := r.httpsClient(caCert, filepath.Join(pki, "license-broker"), "broker")
	asOrdersBroker := r.httpsClient(caCert, filepath.Join(pki, "orders-broker"), "broker")
	r.waitOK(asLicenseBroker, licSignerURL+"/healthz", licSigner, 10*time.Second)

	// ---- the licence signer answers its broker and nobody else ------------------
	if _, err := public.Get(licSignerURL + "/healthz"); err == nil {
		t.Fatal("the licence signer accepted a caller without a certificate")
	}
	entitle := map[string]string{"payment": "not-a-confirmation", "right": "use"}
	for name, hc := range map[string]*http.Client{"the web shop": shop, "another broker": asOrdersBroker} {
		if status, body := postJSON(t, hc, licSignerURL+"/v1/entitlements", entitle, nil); status != http.StatusForbidden || body["error"] != "caller_not_allowed" {
			t.Fatalf("the licence signer answered %s: %d %v", name, status, body)
		}
	}
	// Its own broker is heard, but without a payment confirmation of the
	// ledger there is nothing to sign.
	if status, body := postJSON(t, asLicenseBroker, licSignerURL+"/v1/entitlements", entitle, nil); status != http.StatusForbidden || body["error"] != "payment_not_accepted" {
		t.Fatalf("the licence signer signed without a payment: %d %v", status, body)
	}

	// ---- policy --------------------------------------------------------------------
	for _, u := range []string{"olga", "vera", "oto", "c-77", "c-88"} {
		r.ok(home(u), "login", "--control", controlURL, "--trust", trust, "--user", u)
	}
	policy := r.write("policy/workshop.yaml", string(examples.Workshop("target")))
	r.ok(home("olga"), "policy", "propose", "--summary", "smoke", policy)
	r.ok(home("vera"), "approve", "policy", "1", "--yes")
	r.ok(home("oto"), "instances", "list", "--wait", "1", "--timeout", "30s")
	r.ok(home("oto"), "policy", "release", "1", "--wait", "60s")
	r.waitOK(plain, brokerHealthURL+"/readyz", lic, 15*time.Second)

	token := func(user string) string {
		raw, err := os.ReadFile(filepath.Join(home(user), "token"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	jwk := jose.NewJWK(key.Public().(ed25519.PublicKey))
	// issue asks for a grant and, if one is given, presents it to the broker.
	issueLicense := func(user, purchase string) (int, map[string]any, string) {
		t.Helper()
		status, body := postJSON(t, shop, instanceURL+"/v1/operations/license.issue/authorize",
			map[string]any{"subjectToken": token(user), "resource": map[string]string{"type": "purchase", "id": purchase}, "intent": "issue-" + purchase, "jwk": jwk}, nil)
		g, _ := body["grant"].(string)
		if status != http.StatusOK || g == "" {
			return status, body, "control"
		}
		audience, _ := body["audience"].(string)
		proof, err := grant.Prove(g, audience, key, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		status, body = postJSON(t, shop, brokerURL+"/v1/operations/license.issue", map[string]any{"resource": map[string]string{"type": "purchase", "id": purchase}},
			map[string]string{"Stit-Grant": g, "Stit-Proof": proof})
		return status, body, "broker"
	}

	// Not paid: no licence, wherever the refusal comes from.
	if status, body, where := issueLicense("c-77", "p-501"); status/100 == 2 {
		t.Fatalf("a licence was issued for an unpaid purchase by the %s: %v", where, body)
	}

	// ---- payment -------------------------------------------------------------------
	notify := func(kind, purchase string, amount int64, secret string) int {
		t.Helper()
		body, _ := json.Marshal(broker.Notification{Type: kind, Tenant: tenant, Purchase: purchase, Amount: amount, Currency: "RSD", Reference: "prov-" + purchase})
		status, _ := postJSON(t, public, ledgerURL+"/v1/payments/notifications", body,
			map[string]string{"X-Payment-Signature": broker.ProviderSignature([]byte(secret), body, time.Now())})
		return status
	}
	if status := notify("payment.confirmed", "p-501", 2400000, "somebody-else"); status != http.StatusUnauthorized {
		t.Fatalf("a notification with a wrong signature: %d", status)
	}
	if status := notify("payment.confirmed", "p-501", 100, providerSecret); status != http.StatusUnprocessableEntity {
		t.Fatalf("a notification with a wrong amount: %d", status)
	}
	if status := notify("payment.confirmed", "p-999", 100, providerSecret); status != http.StatusUnprocessableEntity {
		t.Fatalf("a notification for an unknown purchase: %d", status)
	}
	if status := notify("payment.confirmed", "p-501", 2400000, providerSecret); status != http.StatusNoContent {
		t.Fatalf("the payment notification was not accepted: %d", status)
	}

	// ---- one licence -----------------------------------------------------------------
	// Somebody else's purchase stays closed even when it is paid.
	if status, body, where := issueLicense("c-88", "p-501"); status/100 == 2 {
		t.Fatalf("c-88 got a licence for the purchase of c-77 from the %s: %v", where, body)
	}
	status, body, where := issueLicense("c-77", "p-501")
	if status != http.StatusOK {
		t.Fatalf("license.issue refused by the %s: %d %v", where, status, body)
	}
	result, _ := body["result"].(map[string]any)
	license, _ := result["license"].(string)
	ent, _ := result["entitlement"].(map[string]any)
	if strings.Count(license, ".") != 2 || ent["purchase"] != "p-501" || ent["owner"] != "c-77" || ent["product"] != "motoflasher-pro" || ent["right"] != "use" {
		t.Fatalf("license.issue result: %v", body)
	}
	// The licence is signed with the entitlement key that only the licence
	// signer holds and that the trust file publishes.
	var tf struct {
		Entitle map[string]string `json:"entitle"`
	}
	rawTrust, _ := os.ReadFile(trust)
	json.Unmarshal(rawTrust, &tf)
	verified := false
	parts := strings.Split(license, ".")
	sig, _ := jose.UnB64(parts[2])
	for _, pub := range tf.Entitle {
		if k, err := jose.UnB64(pub); err == nil && ed25519.Verify(ed25519.PublicKey(k), []byte(parts[0]+"."+parts[1]), sig) {
			verified = true
		}
	}
	if !verified {
		t.Fatalf("the licence does not verify with the entitlement key of the trust file (%d keys)", len(tf.Entitle))
	}
	// Asking again yields the same licence, not a second one.
	status, body, where = issueLicense("c-77", "p-501")
	if result, _ := body["result"].(map[string]any); status/100 == 2 && result["license"] != license {
		t.Fatalf("a second, different licence was issued by the %s: %v", where, body)
	}

	for _, p := range []*proc{lic, ledger, licSigner, control} {
		if !p.stop(12 * time.Second) {
			t.Fatalf("%s did not stop on SIGTERM", p.name)
		}
		if p.err != nil {
			t.Fatalf("%s exited with %v after SIGTERM", p.name, p.err)
		}
	}
}
