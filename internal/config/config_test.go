package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) Getenv { return func(k string) string { return m[k] } }

const controlYAML = `
trustDomain: stit.example
issuer: stit-control
store: {driver: postgres, url: "postgres://stit@db/stit", migrate: true}
keys: {dir: /etc/stit/keys/control}
api:
  listen: 0.0.0.0:8443
  tls: {cert: /etc/stit/tls/api.crt, key: /etc/stit/tls/api.key}
instance:
  listen: 0.0.0.0:9443
  tls: {cert: /etc/stit/tls/control.crt, key: /etc/stit/tls/control.key, ca: /etc/stit/tls/ca.crt}
auth:
  oidc: {issuer: "https://id.example", audience: stit, defaultRisk: low}
signer: {url: "https://signer.example:7443", name: policy}
relays: ["relay-a.example:7443", "relay-b.example:7443"]
tenants:
  - {name: workshop, environments: [production, staging]}
audit: {anchorDir: /var/lib/stit/anchor, checkpointInterval: 5m}
outbox: {sink: log, interval: 5s}
rollout: {stages: [5, 25, 100], soak: 10m, silenceHalt: 45s, tickInterval: 5s}
bundleTTL: 15m
leaseTTL: 60s
privilegedFreshness: 15m
health: {listen: "127.0.0.1:8081"}
`

func TestControlParsesAndValidates(t *testing.T) {
	var c Control
	if err := Parse([]byte(controlYAML), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyEnv(env(nil))
	if err := c.Validate(false); err != nil {
		t.Fatal(err)
	}
	if c.BundleTTL.D() != 15*time.Minute || c.Rollout.Soak.D() != 10*time.Minute || c.LeaseTTL.D() != time.Minute {
		t.Fatalf("durations: %v %v %v", c.BundleTTL, c.Rollout.Soak, c.LeaseTTL)
	}
	if len(c.Tenants) != 1 || len(c.Tenants[0].Environments) != 2 || c.Relays[1] != "relay-b.example:7443" {
		t.Fatalf("lists: %+v %+v", c.Tenants, c.Relays)
	}
	if c.Outbox.Interval.Or(time.Hour) != 5*time.Second || Duration(0).Or(time.Hour) != time.Hour {
		t.Fatal("Duration.Or")
	}
}

func TestStrictDecoding(t *testing.T) {
	cases := map[string]string{
		"unknown key":        "trustDomain: a\nlistn: 1\n",
		"unknown nested key": "trustDomain: a\ntls: {cert: a, kee: b}\n",
		"two documents":      "trustDomain: a\n---\ntrustDomain: b\n",
		"empty":              "",
		"bad duration":       "trustDomain: a\nhelloInterval: soon\n",
		"negative duration":  "trustDomain: a\nhelloInterval: -5s\n",
		"number as duration": "trustDomain: a\nhelloInterval: [1]\n",
		"duplicate key":      "trustDomain: a\ntrustDomain: b\n",
	}
	for name, src := range cases {
		var r Relay
		if err := Parse([]byte(src), &r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadNamesTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "relay.yaml")
	if err := os.WriteFile(p, []byte("zonee: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var r Relay
	err := Load(p, &r)
	if err == nil || !strings.Contains(err.Error(), "relay.yaml") || !strings.Contains(err.Error(), "zonee") {
		t.Fatalf("error does not name the file and the key: %v", err)
	}
	if err := Load(filepath.Join(t.TempDir(), "missing.yaml"), &r); err == nil {
		t.Fatal("a missing file was accepted")
	}
}

func TestControlEnvOverridesSecrets(t *testing.T) {
	var c Control
	if err := Parse([]byte(controlYAML), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyEnv(env(map[string]string{"STIT_DATABASE_URL": "postgres://stit:secret@db/stit", "STIT_OUTBOX_WEBHOOK_SECRET": "0123456789abcdef"}))
	if c.Store.URL != "postgres://stit:secret@db/stit" || c.Outbox.WebhookSecret != "0123456789abcdef" {
		t.Fatalf("env not applied: %+v", c.Store)
	}
	// The secret cannot come from the file.
	var d Control
	if err := Parse([]byte(controlYAML+"\noutbox: {webhookSecret: x}\n"), &d); err == nil {
		t.Fatal("a webhook secret in the file was accepted")
	}
}

func TestControlValidation(t *testing.T) {
	load := func(edit func(*Control)) *Control {
		var c Control
		if err := Parse([]byte(controlYAML), &c); err != nil {
			t.Fatal(err)
		}
		c.ApplyEnv(env(nil))
		edit(&c)
		return &c
	}
	bucket := func(edit func(*AnchorS3)) func(*Control) {
		return func(c *Control) {
			c.Audit.AnchorDir, c.Audit.RetentionDays = "", 365
			c.Audit.AnchorS3 = &AnchorS3{URL: "https://s3.example/audit", Region: "eu", LockDays: 400, AccessKey: "a", SecretKey: "b"}
			edit(c.Audit.AnchorS3)
		}
	}
	if err := load(bucket(func(*AnchorS3) {})).Validate(false); err != nil {
		t.Fatalf("a bucket for the checkpoints: %v", err)
	}
	approvals := func(origin string, console ...string) func(*Control) {
		return func(c *Control) {
			if err := Parse([]byte("webauthn: {rpID: example.internal}\napprovals: {listen: \"0.0.0.0:8446\", tls: {cert: c, key: k}}\n"), c); err != nil {
				t.Fatal(err)
			}
			c.WebAuthn.RPOrigins, c.Approvals.Origin = append(console, "https://console.example.internal"), origin
		}
	}
	if err := load(approvals("https://approve.example.internal")).Validate(false); err != nil {
		t.Fatalf("an approval page: %v", err)
	}
	bad := map[string]func(*Control){
		"approvals on the console":     approvals("https://console.example.internal"),
		"approvals without TLS":        approvals("http://approve.example.internal"),
		"approvals on a foreign name":  approvals("https://approve-example.internal"),
		"approvals with a path":        approvals("https://approve.example.internal/a"),
		"approvals without an origin":  approvals(""),
		"approvals without webauthn":   func(c *Control) { approvals("https://approve.example.internal")(c); c.WebAuthn = nil },
		"one hardware key is no spare": func(c *Control) { approvals("https://approve.example.internal")(c); c.WebAuthn.HardwareKeys = 1 },
		"attestation without makers": func(c *Control) {
			approvals("https://approve.example.internal")(c)
			c.WebAuthn.HardwareKeys, c.WebAuthn.Attestation = 2, &KeyAttestation{Models: map[string]string{"a": "b"}}
		},
		"attestation without models": func(c *Control) {
			approvals("https://approve.example.internal")(c)
			c.WebAuthn.HardwareKeys, c.WebAuthn.Attestation = 2, &KeyAttestation{Roots: "makers.pem"}
		},
		"attestation nobody asks for": func(c *Control) {
			approvals("https://approve.example.internal")(c)
			c.WebAuthn.Attestation = &KeyAttestation{Roots: "makers.pem", Models: map[string]string{"a": "b"}}
		},
		"bucket over http":           bucket(func(s *AnchorS3) { s.URL = "http://s3.example/audit" }),
		"bucket without credentials": bucket(func(s *AnchorS3) { s.SecretKey = "" }),
		"prefix without a slash":     bucket(func(s *AnchorS3) { s.Prefix = "stit" }),
		"lock ends before retention": bucket(func(s *AnchorS3) { s.LockDays = 365 }),
		"two anchors": func(c *Control) {
			bucket(func(*AnchorS3) {})(c)
			c.Audit.AnchorDir = "/var/lib/stit/anchor"
		},
		"no trust domain":      func(c *Control) { c.TrustDomain = "" },
		"upper case domain":    func(c *Control) { c.TrustDomain = "Stit.Example" },
		"unknown driver":       func(c *Control) { c.Store.Driver = "sqlite" },
		"postgres without url": func(c *Control) { c.Store.URL = "" },
		"no keys":              func(c *Control) { c.Keys.Dir = "" },
		"api without tls":      func(c *Control) { c.API.TLS = TLSFiles{} },
		"instance without ca":  func(c *Control) { c.Instance.TLS.CA = "" },
		"no oidc":              func(c *Control) { c.Auth.OIDC = OIDC{} },
		"http issuer":          func(c *Control) { c.Auth.OIDC.Issuer = "http://id.example" },
		"bad risk":             func(c *Control) { c.Auth.OIDC.DefaultRisk = "tiny" },
		"http signer":          func(c *Control) { c.Signer.URL = "http://signer:7443" },
		"signer with path":     func(c *Control) { c.Signer.URL = "https://signer:7443/v1" },
		"tenant twice":         func(c *Control) { c.Tenants = append(c.Tenants, c.Tenants[0]) },
		"tenant without env":   func(c *Control) { c.Tenants[0].Environments = nil },
		"scim token, not hash": func(c *Control) { c.Tenants[0].SCIMTokenSHA256 = "the-token-itself" },
		"relay without port":   func(c *Control) { c.Relays = []string{"relay"} },
		"stages not to 100":    func(c *Control) { c.Rollout.Stages = []int{5, 50} },
		"stages decreasing":    func(c *Control) { c.Rollout.Stages = []int{50, 5, 100} },
		"webhook no secret":    func(c *Control) { c.Outbox.Sink = "webhook"; c.Outbox.Webhook.URL = "https://hooks.example/x" },
		"webhook over http": func(c *Control) {
			c.Outbox.Sink = "webhook"
			c.Outbox.Webhook.URL = "http://hooks.example/x"
			c.Outbox.WebhookSecret = "0123456789abcdef"
		},
		"export over http": func(c *Control) { c.Audit.Export = AuditExport{Format: "ndjson", URL: "http://siem.example"} },
		"export, no token": func(c *Control) { c.Audit.Export = AuditExport{Format: "splunk-hec", URL: "https://siem.example"} },
		"export, no port":  func(c *Control) { c.Audit.Export = AuditExport{Format: "syslog", Address: "siem.example"} },
		"export, no key": func(c *Control) {
			c.Audit.Export = AuditExport{Format: "syslog", Address: "siem.example:6514", TLS: TLSFiles{Cert: "x"}}
		},
		"export, unknown":   func(c *Control) { c.Audit.Export.Format = "carrier-pigeon" },
		"unknown sink":      func(c *Control) { c.Outbox.Sink = "kafka" },
		"dev users no dev":  func(c *Control) { c.Dev.Users = []DevUser{{Subject: "x", Tenant: "y"}} },
		"bad listen":        func(c *Control) { c.API.Listen = "8443" },
		"bad health listen": func(c *Control) { c.Health.Listen = "nope" },
	}
	for name, edit := range bad {
		if err := load(edit).Validate(false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Every problem is reported at once.
	err := load(func(c *Control) { c.TrustDomain = ""; c.Keys.Dir = ""; c.Signer.URL = "" }).Validate(false)
	if err == nil || strings.Count(err.Error(), ";") < 2 {
		t.Fatalf("problems are not collected: %v", err)
	}
}

func TestControlDevMode(t *testing.T) {
	var c Control
	if err := Parse([]byte(controlYAML), &c); err != nil {
		t.Fatal(err)
	}
	// The development identity provider never faces a network.
	if err := c.Validate(true); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("--dev on 0.0.0.0 was accepted: %v", err)
	}
	c.API.Listen = "127.0.0.1:8443"
	c.Auth.OIDC = OIDC{}
	c.Store = Store{Driver: "memory"}
	c.Dev.Users = []DevUser{{Subject: "dev", Tenant: "workshop"}}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
	// In development the user API may be plain HTTP, but half a key pair
	// is still a mistake.
	c.API.TLS = TLSFiles{}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
	c.API.TLS = TLSFiles{Cert: "only.crt"}
	if err := c.Validate(true); err == nil {
		t.Fatal("a certificate without a key was accepted")
	}
	for addr, want := range map[string]bool{"127.0.0.1:1": true, "localhost:1": true, "[::1]:1": true, "0.0.0.0:1": false, ":1": false, "10.0.0.1:1": false, "example.com:1": false, "bad": false} {
		if IsLoopback(addr) != want {
			t.Errorf("IsLoopback(%q) = %v", addr, !want)
		}
	}
}

const signerYAML = `
trustDomain: stit.example
listen: 0.0.0.0:7443
tls: {cert: s.crt, key: s.key, ca: ca.crt}
keyDir: /etc/stit/keys/signer
controlKeysFile: /etc/stit/keys/signer/control-keys.json
approvers:
  vera: ["AAAA"]
statePath: /var/lib/stit/signer/state.json
`

func TestSigner(t *testing.T) {
	var c Signer
	if err := Parse([]byte(signerYAML), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(false); err != nil || c.Approvals() != 1 {
		t.Fatalf("%v %d", err, c.Approvals())
	}
	zero := 0
	c.MinApprovals = &zero
	if err := c.Validate(false); err == nil || !strings.Contains(err.Error(), "--dev") {
		t.Fatalf("minApprovals 0 outside --dev: %v", err)
	}
	if err := c.Validate(true); err != nil {
		t.Fatal(err)
	}
	one := 1
	c.MinApprovals, c.Approvers = &one, nil
	if err := c.Validate(false); err == nil {
		t.Fatal("approvals required but no approvers")
	}
	c.Approvers = map[string][]string{"vera": {"AAAA"}}
	c.StatePath = ""
	if err := c.Validate(false); err == nil {
		t.Fatal("a signer without memory was accepted outside --dev")
	}
	c.StatePath, c.ControlKeysFile = "x", ""
	if err := c.Validate(false); err == nil {
		t.Fatal("a signer without control keys was accepted")
	}
}

func TestRelay(t *testing.T) {
	src := `
trustDomain: stit.example
zone: zone-a
tunnel: {listen: "0.0.0.0:7444"}
clients: {listen: "0.0.0.0:7443"}
tls: {cert: r.crt, key: r.key, ca: ca.crt}
trust: /etc/stit/trust.json
maxFlows: 10000
weights: {workshop: 3}
helloInterval: 5s
`
	var c Relay
	if err := Parse([]byte(src), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Weights["rival"] = 0
	if err := c.Validate(); err == nil {
		t.Fatal("an organisation without any share was accepted")
	}
	delete(c.Weights, "rival")
	c.MaxFlows = 0
	if err := c.Validate(); err == nil {
		t.Fatal("shares of an unlimited relay were accepted")
	}
	c.MaxFlows = 10000
	c.Zone = "Zone A"
	if err := c.Validate(); err == nil {
		t.Fatal("an invalid zone was accepted")
	}
	c.Zone, c.Trust = "zone-a", ""
	if err := c.Validate(); err == nil {
		t.Fatal("a relay without trust file was accepted")
	}
}

const gatewayYAML = `
securityTxt: {contact: ["mailto:security@shop.example"], expires: 2027-06-30, languages: [sr, en]}
http3: {listen: "0.0.0.0:443"}
trustDomain: stit.example
tenant: workshop
environment: production
name: gateway-1
identity: {cert: g.crt, key: g.key, ca: ca.crt}
control: {url: "https://control.example:9443"}
trust: /etc/stit/trust.json
stateDir: /var/lib/stit/gateway
queue: {capacity: 5000, persist: true}
listen: 0.0.0.0:443
tls: {cert: public.crt, key: public.key}
auth:
  oidc: {issuer: "https://id.example", audience: shop}
backends:
  shop-web: {url: "https://10.0.3.10:8443", mtls: true}
static:
  shop-web: /srv/shop/static
quarantine: {dir: /var/lib/stit/quarantine, published: /var/lib/stit/published}
secrets:
  "secret:payment-webhook": {env: STIT_SECRET_PAYMENT_WEBHOOK}
trustedProxies: [10.0.0.0/8, 192.168.1.7]
bodyTimeout: 10s
`

func TestGateway(t *testing.T) {
	load := func() *Gateway {
		var c Gateway
		if err := Parse([]byte(gatewayYAML), &c); err != nil {
			t.Fatal(err)
		}
		c.ApplyEnv(env(map[string]string{"STIT_QUEUE_KEY": "a2V5"}))
		return &c
	}
	c := load()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Tenant != "workshop" || c.Name != "gateway-1" || c.Queue.Key != "a2V5" || !c.Backends["shop-web"].MTLS {
		t.Fatalf("inline point not decoded: %+v", c.Point)
	}
	px, err := c.Proxies()
	if err != nil || len(px) != 2 || px[1].Bits() != 32 {
		t.Fatalf("proxies: %v %v", px, err)
	}
	bad := map[string]func(*Gateway){
		"persist without key": func(c *Gateway) { c.Queue.Key = "" },
		"persist no dir":      func(c *Gateway) { c.StateDir = "" },
		"mtls over http":      func(c *Gateway) { c.Backends["shop-web"] = Backend{URL: "http://10.0.3.10", MTLS: true} },
		"backend not a url":   func(c *Gateway) { c.Backends["shop-web"] = Backend{URL: "10.0.3.10:80"} },
		"secret both":         func(c *Gateway) { c.Secrets["secret:x"] = SecretSource{Env: "A", File: "b"} },
		"secret neither":      func(c *Gateway) { c.Secrets["secret:x"] = SecretSource{} },
		"half quarantine":     func(c *Gateway) { c.Quarantine.Published = "" },
		"bad proxy":           func(c *Gateway) { c.TrustedProxies = []string{"lb.internal"} },
		"http control":        func(c *Gateway) { c.Control.URL = "http://control:9443" },
		"long wait":           func(c *Gateway) { c.SyncWaitSeconds = 60 },
		"bad scheme":          func(c *Gateway) { c.Scheme = "gopher" },
		"no name":             func(c *Gateway) { c.Name = "" },
		"half tls":            func(c *Gateway) { c.TLS.Key = "" },
		"instances":           func(c *Gateway) { c.Instances = -1 },
		"no contact":          func(c *Gateway) { c.SecurityTxt.Contact = nil },
		"contact not a URI":   func(c *Gateway) { c.SecurityTxt.Contact = []string{"security@shop.example"} },
		"a second line": func(c *Gateway) {
			c.SecurityTxt.Contact = []string{"mailto:a@shop.example\nPolicy: https://evil.example"}
		},
		"policy over http":    func(c *Gateway) { c.SecurityTxt.Policy = "http://shop.example/policy" },
		"no last day":         func(c *Gateway) { c.SecurityTxt.Expires = "soon" },
		"security.txt, Envoy": func(c *Gateway) { c.HTTP3, c.ExtAuthz = nil, true },
		"HTTP/3, Envoy":       func(c *Gateway) { c.SecurityTxt, c.ExtAuthz = nil, true },
		"HTTP/3 without TLS":  func(c *Gateway) { c.TLS = TLSFiles{} },
		"HTTP/3, no port":     func(c *Gateway) { c.HTTP3.Listen = "0.0.0.0:0" },
		"HTTP/3, wrong port":  func(c *Gateway) { c.HTTP3.Port = 70000 },
	}
	for name, edit := range bad {
		c := load()
		edit(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBroker(t *testing.T) {
	base := `
trustDomain: stit.example
tenant: workshop
environment: production
name: %s
identity: {cert: b.crt, key: b.key, ca: ca.crt}
control: {url: "https://control.example:9443"}
trust: /etc/stit/trust.json
listen: 0.0.0.0:8443
store: {driver: postgres}
domain: %s
`
	parse := func(src string, e map[string]string) *Broker {
		var c Broker
		if err := Parse([]byte(src), &c); err != nil {
			t.Fatal(err)
		}
		c.ApplyEnv(env(e))
		return &c
	}
	db := map[string]string{"STIT_BROKER_DATABASE_URL": "postgres://orders@db/orders"}

	orders := parse(strings.Replace(strings.Replace(base, "%s", "orders-broker-1", 1), "%s", "orders", 1), db)
	if err := orders.Validate(); err != nil {
		t.Fatal(err)
	}
	if orders.GrantAudience() != "orders-broker" || orders.IsCritical() || orders.Store.URL == "" {
		t.Fatalf("orders defaults: %q %v", orders.GrantAudience(), orders.IsCritical())
	}
	if err := parse(strings.Replace(strings.Replace(base, "%s", "orders-broker-1", 1), "%s", "orders", 1), nil).Validate(); err == nil {
		t.Fatal("postgres without a URL was accepted")
	}

	lic := parse(strings.Replace(strings.Replace(base, "%s", "license-broker-1", 1), "%s", "licensing", 1), db)
	if err := lic.Validate(); err == nil {
		t.Fatal("licensing without a signer URL was accepted")
	}
	lic.Licensing.Signer.URL = "https://license-signer.example:7443"
	if err := lic.Validate(); err != nil {
		t.Fatal(err)
	}
	if lic.GrantAudience() != "license-broker" || !lic.IsCritical() {
		t.Fatalf("licensing defaults: %q %v", lic.GrantAudience(), lic.IsCritical())
	}
	no := false
	lic.Critical, lic.Audience = &no, "other"
	if lic.IsCritical() || lic.GrantAudience() != "other" {
		t.Fatal("overrides ignored")
	}

	// The ledger does not talk to the control plane, but it needs its key
	// and the provider's secret - from the environment only.
	ledgerSrc := `
trustDomain: stit.example
tenant: workshop
environment: production
name: payment-ledger
identity: {cert: l.crt, key: l.key, ca: ca.crt}
listen: 0.0.0.0:8444
store: {driver: memory}
domain: ledger
ledger: {keyDir: /etc/stit/keys/ledger}
`
	if err := parse(ledgerSrc, nil).Validate(); err == nil || !strings.Contains(err.Error(), "STIT_PROVIDER_SECRET") {
		t.Fatalf("ledger without provider secret: %v", err)
	}
	if err := parse(ledgerSrc, map[string]string{"STIT_PROVIDER_SECRET": "0123456789abcdef"}).Validate(); err != nil {
		t.Fatal(err)
	}
	if err := parse(strings.Replace(ledgerSrc, "domain: ledger", "domain: payments", 1), nil).Validate(); err == nil {
		t.Fatal("an unknown domain was accepted")
	}
}

func TestLicenseSigner(t *testing.T) {
	src := `
trustDomain: stit.example
listen: 0.0.0.0:7443
tls: {cert: s.crt, key: s.key, ca: ca.crt}
keyDir: /etc/stit/keys/license-signer
ledgerKeysFile: /etc/stit/keys/license-signer/ledger-keys.json
catalog:
  motoflasher-pro: [use]
journal: {driver: postgres}
allow:
  - spiffe://stit.example/tenant/workshop/env/production/broker/license-broker-1
`
	var c LicenseSigner
	if err := Parse([]byte(src), &c); err != nil {
		t.Fatal(err)
	}
	c.ApplyEnv(env(map[string]string{"STIT_LICENSE_DATABASE_URL": "postgres://lic@db/lic"}))
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Allow = []string{"spiffe://other.example/tenant/workshop/env/production/broker/x"}
	if err := c.Validate(); err == nil {
		t.Fatal("a caller of another trust domain was accepted")
	}
	c.Allow = nil
	if err := c.Validate(); err == nil {
		t.Fatal("a signer that answers nobody in particular was accepted")
	}
}

func TestBrokerMailConfiguration(t *testing.T) {
	good := func() *Mail {
		return &Mail{SMTP: "smtp.example.test:587", From: "shop@example.test", Username: "u", Password: "p", Templates: map[string]MailTemplate{"a": {Subject: "s", Text: "t"}}}
	}
	var p problems
	if good().check(&p); p.err() != nil {
		t.Fatal(p.err())
	}
	for name, change := range map[string]func(*Mail){
		"no port":               func(m *Mail) { m.SMTP = "smtp.example.test" },
		"plaintext to a remote": func(m *Mail) { m.Plaintext = true },
		"sender with a name":    func(m *Mail) { m.From = "Shop <shop@example.test>" },
		"no templates":          func(m *Mail) { m.Templates = nil },
		"no password":           func(m *Mail) { m.Password = "" },
	} {
		var p problems
		m := good()
		change(m)
		if m.check(&p); p.err() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnOrganisationHasRegionOwnerAndRetention(t *testing.T) {
	load := func(org string) (*Control, error) {
		var c Control
		src := strings.Replace(controlYAML, "{name: workshop, environments: [production, staging]}", "{name: workshop, environments: [production], "+org+"}\n  - {name: rival, environments: [production]}", 1)
		if err := Parse([]byte(src+"region: eu-central\n"), &c); err != nil {
			t.Fatal(err)
		}
		c.ApplyEnv(env(nil))
		c.Audit.RetentionDays = 90
		return &c, c.Validate(false)
	}
	c, err := load("owner: platform, region: eu-central, retentionDays: 365")
	if err != nil {
		t.Fatal(err)
	}
	if c.Tenants[0].Owner != "platform" || c.Retention("workshop") != 365 || c.Retention("rival") != 90 || c.Retention("unlisted") != 90 {
		t.Errorf("%+v", c.Tenants)
	}
	if c, err = load("retentionDays: 0"); err != nil || c.Retention("workshop") != 0 {
		t.Errorf("keeping everything: %v", err)
	}
	if _, err := load("region: us-east"); err == nil || !strings.Contains(err.Error(), "us-east") {
		t.Errorf("data of another region: %v", err)
	}
	if _, err := load("retentionDays: 7"); err == nil {
		t.Error("a week was accepted")
	}
	c, _ = load("retentionDays: 365")
	c.Audit.AnchorDir, c.Audit.AnchorS3 = "", &AnchorS3{URL: "https://s3.example/audit", Region: "eu", LockDays: 100, AccessKey: "a", SecretKey: "b"}
	if err := c.Validate(false); err == nil {
		t.Error("the checkpoints may go before the events of one organisation")
	}
}
