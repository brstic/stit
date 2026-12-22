package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/private"
)

// run executes the command line in process.
func run(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	e := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return env[k] }, Now: time.Now}
	code = Main(args, e)
	return code, out.String(), errb.String()
}

func mustRun(t *testing.T, env map[string]string, args ...string) string {
	t.Helper()
	code, out, errb := run(t, env, args...)
	if code != 0 {
		t.Fatalf("stit %s: exit %d\n%s%s", strings.Join(args, " "), code, out, errb)
	}
	return out
}

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && private.Check(path) == nil {
		return 0o600 // Windows has access lists instead of modes
	}
	return st.Mode().Perm()
}

// The CLI and the control plane must agree on the proof of possession.
func TestProofConstantsMatchTheControlPlane(t *testing.T) {
	if proofAudience != control.ProofAudience || proofHeader != control.ProofHeader {
		t.Fatalf("proof: %q/%q, control plane: %q/%q", proofAudience, proofHeader, control.ProofAudience, control.ProofHeader)
	}
}

func TestParseAcceptsFlagsAnywhere(t *testing.T) {
	cases := []struct {
		args    []string
		pos     []string
		l, p    string
		verbose bool
	}{
		{[]string{"orders-db", "-L", "5432"}, []string{"orders-db"}, "5432", "", false},
		{[]string{"-L", "5432", "orders-db"}, []string{"orders-db"}, "5432", "", false},
		{[]string{"--purpose=incident", "orders-db", "-v", "-L=1"}, []string{"orders-db"}, "1", "incident", true},
		{[]string{"a", "b", "-v", "c"}, []string{"a", "b", "c"}, "", "", true},
		{[]string{"a", "--", "-L", "x"}, []string{"a", "-L", "x"}, "", "", false},
		{[]string{"--", "-v"}, []string{"-v"}, "", "", false},
		{nil, nil, "", "", false},
	}
	for _, c := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		fs.SetOutput(new(bytes.Buffer))
		l := fs.String("L", "", "")
		p := fs.String("purpose", "", "")
		v := fs.Bool("v", false, "")
		pos, err := parse(fs, c.args)
		if err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if strings.Join(pos, "|") != strings.Join(c.pos, "|") || *l != c.l || *p != c.p || *v != c.verbose {
			t.Errorf("%v: positional %v, -L %q, --purpose %q, -v %v", c.args, pos, *l, *p, *v)
		}
	}
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(new(bytes.Buffer))
	if _, err := parse(fs, []string{"a", "--nope"}); err == nil {
		t.Fatal("an unknown flag after a positional argument was accepted")
	} else if _, ok := err.(*usageError); !ok {
		t.Fatalf("an unknown flag is a usage error, got %T", err)
	}
}

func TestExitCodes(t *testing.T) {
	home := t.TempDir()
	env := map[string]string{"STIT_HOME": home}
	cases := []struct {
		args []string
		code int
		want string // on stderr
	}{
		{nil, 2, "Usage: stit"},
		{[]string{"--help"}, 0, "Usage: stit"},
		{[]string{"frobnicate"}, 2, `unknown command "frobnicate"`},
		{[]string{"ca"}, 2, "Usage: stit ca"},
		{[]string{"ca", "--help"}, 0, "issue a certificate"},
		{[]string{"ca", "destroy"}, 2, `unknown subcommand "destroy"`},
		{[]string{"ca", "init"}, 2, "--dir and --trust-domain are required"},
		{[]string{"ca", "init", "--help"}, 0, "Usage: stit ca init"},
		{[]string{"ca", "init", "--nope"}, 2, "flag provided but not defined"},
		{[]string{"ca", "init", "extra", "--dir", "x", "--trust-domain", "stit.test"}, 2, "wrong number of arguments"},
		{[]string{"connect"}, 2, "wrong number of arguments"},
		{[]string{"connect", "orders-db"}, 2, "-L [ADDRESS:]PORT is required"},
		{[]string{"connect", "orders-db", "-L", "http"}, 2, "neither PORT nor ADDRESS:PORT"},
		{[]string{"sessions", "list", "--state", "sleeping"}, 2, "--state is active, expired or revoked"},
		{[]string{"sessions", "list"}, 1, "not signed in"},
		{[]string{"device", "pubkey"}, 1, "no device key"},
		{[]string{"policy", "release", "one"}, 2, ""},
		{[]string{"policy", "kubernetes", "--namespace", "shop", "."}, 2, "--tenant"},
		{[]string{"policy", "kubernetes", "--tenant", "workshop", "--namespace", "a\nb", "."}, 2, "Kubernetes name"},
		{[]string{"policy", "firewall", "--tenant", "workshop", "--site", "s", "."}, 2, "--connector"},
		{[]string{"policy", "firewall", "--tenant", "workshop", "--site", "s", "--connector", "10.0.8.10", "--out", "relay.example:7444", "."}, 2, "does not follow names"},
		{[]string{"policy", "unit", "shop-web"}, 2, "--tenant"},
		{[]string{"policy", "unit", "--tenant", "workshop", "--exec", "php-fpm", "shop-web", "."}, 2, "absolute path"},
		{[]string{"policy", "unit", "--tenant", "workshop", "--socket", "/run/x", "shop-web", "."}, 2, "--php-fpm"},
		{[]string{"policy", "unit", "--tenant", "workshop", "--apparmor", "--with-apparmor", "shop-web", "."}, 2, "one file at a time"},
		{[]string{"policy", "unit", "--tenant", "workshop", "--journal", "--exec", "/bin/true", "shop-web", "."}, 2, "one file at a time"},
		{[]string{"policy", "container", "--tenant", "workshop", "shop-web", "."}, 2, "--image and --exec"},
		{[]string{"policy", "container", "--tenant", "workshop", "--nftables", "--gvisor", "shop-web", "."}, 2, "one file at a time"},
		{[]string{"approve", "policy", "1"}, 2, "--hash"},
		{[]string{"login", "--control", "http://control.example", "--token", "x"}, 2, "plain http"},
		{[]string{"login", "--control", "https://control.example"}, 2, ""},
		{[]string{"keys", "generate", "--dir", "x"}, 2, "--dir and --trust-domain are required"},
	}
	for _, c := range cases {
		code, _, stderr := run(t, env, c.args...)
		if code != c.code || !strings.Contains(stderr, c.want) {
			t.Errorf("stit %s: exit %d (want %d), stderr %q (want %q)", strings.Join(c.args, " "), code, c.code, stderr, c.want)
		}
	}
	if code, out, _ := run(t, env, "version"); code != 0 || !strings.HasPrefix(out, "stit ") {
		t.Fatalf("version: %d %q", code, out)
	}
}

func TestLocalAddr(t *testing.T) {
	good := map[string]string{
		"5432":           "127.0.0.1:5432", // never the whole network by default
		":5432":          "127.0.0.1:5432",
		"127.0.0.1:5432": "127.0.0.1:5432",
		"0.0.0.0:5432":   "0.0.0.0:5432", // only when asked for
		"[::1]:5432":     "[::1]:5432",
		"0":              "127.0.0.1:0",
	}
	for in, want := range good {
		if got, err := localAddr(in); err != nil || got != want {
			t.Errorf("localAddr(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "70000", "-1", "host", "host:port", "host:70000", "1:2:3"} {
		if got, err := localAddr(in); err == nil {
			t.Errorf("localAddr(%q) = %q, want an error", in, got)
		}
	}
}

func TestCheckControlURL(t *testing.T) {
	good := map[string]string{
		"https://control.example":       "https://control.example",
		"https://control.example:8443/": "https://control.example:8443",
		"http://127.0.0.1:8080":         "http://127.0.0.1:8080",
		"http://localhost:8080":         "http://localhost:8080",
		"http://[::1]:8080":             "http://[::1]:8080",
	}
	for in, want := range good {
		if got, err := checkControlURL(in); err != nil || got != want {
			t.Errorf("checkControlURL(%q) = %q, %v", in, got, err)
		}
	}
	// A bearer token never travels in the clear to another machine.
	for _, in := range []string{"http://control.example", "http://10.0.0.5:8080", "control.example", "ftp://control.example", "https://u:p@control.example", "https://control.example/?x=1", ""} {
		if got, err := checkControlURL(in); err == nil {
			t.Errorf("checkControlURL(%q) = %q, want an error", in, got)
		}
	}
}

func TestIDFromFlags(t *testing.T) {
	const td = "stit.test"
	good := []struct {
		role, name, tenant, env, site string
		want                          string
	}{
		{identity.RoleControl, "", "", "", "", "spiffe://stit.test/control"},
		{identity.RoleRelay, "zone-a", "", "", "", "spiffe://stit.test/relay/zone-a"},
		{identity.RoleSigner, "policy", "", "", "", "spiffe://stit.test/signer/policy"},
		{identity.RoleConnector, "c1", "workshop", "production", "belgrade-dc", "spiffe://stit.test/tenant/workshop/env/production/site/belgrade-dc/connector/c1"},
		{identity.RoleAgent, "a1", "workshop", "production", "belgrade-dc", "spiffe://stit.test/tenant/workshop/env/production/site/belgrade-dc/agent/a1"},
		{identity.RoleWorkload, "shop-web", "workshop", "production", "", "spiffe://stit.test/tenant/workshop/env/production/workload/shop-web"},
		{identity.RoleBroker, "orders-broker", "workshop", "production", "", "spiffe://stit.test/tenant/workshop/env/production/broker/orders-broker"},
		{identity.RoleGateway, "gw1", "workshop", "production", "", "spiffe://stit.test/tenant/workshop/env/production/gateway/gw1"},
	}
	for _, c := range good {
		id, err := idFromFlags(td, c.role, c.name, c.tenant, c.env, c.site)
		if err != nil || id.String() != c.want {
			t.Errorf("%s: %q, %v; want %q", c.role, id.String(), err, c.want)
			continue
		}
		if back, err := identity.Parse(id.String()); err != nil || back != id {
			t.Errorf("%s does not parse back: %v", id, err)
		}
	}
	bad := [][5]string{
		{"", "x", "", "", ""},
		{"root", "x", "", "", ""},
		{identity.RoleControl, "named", "", "", ""},
		{identity.RoleRelay, "", "", "", ""},
		{identity.RoleRelay, "zone-a", "workshop", "", ""},
		{identity.RoleConnector, "c1", "workshop", "production", ""},
		{identity.RoleConnector, "", "workshop", "production", "site"},
		{identity.RoleWorkload, "w", "workshop", "", ""},
		{identity.RoleGateway, "g", "workshop", "production", "site"},
	}
	for _, c := range bad {
		if id, err := idFromFlags(td, c[0], c[1], c[2], c[3], c[4]); err == nil {
			t.Errorf("%v accepted as %s", c, id)
		} else if _, ok := err.(*usageError); !ok {
			t.Errorf("%v: %T is not a usage error", c, err)
		}
	}
}

func TestCAAndKeys(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	out := mustRun(t, nil, "ca", "init", "--dir", caDir, "--trust-domain", "stit.test")
	if !strings.Contains(out, "stit.test") {
		t.Fatalf("ca init: %s", out)
	}
	if m := perm(t, filepath.Join(caDir, "ca.key")); m != 0o600 {
		t.Fatalf("ca.key has mode %o", m)
	}
	before, _ := os.ReadFile(filepath.Join(caDir, "ca.key"))
	if code, _, stderr := run(t, nil, "ca", "init", "--dir", caDir, "--trust-domain", "stit.test"); code != 1 || !strings.Contains(stderr, "exist") {
		t.Fatalf("a second ca init: exit %d %s", code, stderr)
	}
	if after, _ := os.ReadFile(filepath.Join(caDir, "ca.key")); !bytes.Equal(before, after) {
		t.Fatal("the CA key was replaced")
	}
	if code, _, _ := run(t, nil, "ca", "init", "--dir", filepath.Join(dir, "ca2"), "--trust-domain", "Not A Domain"); code == 0 {
		t.Fatal("an invalid trust domain was accepted")
	}

	// Issue: the identity is in the certificate, the key is private.
	relayDir := filepath.Join(dir, "relay")
	mustRun(t, nil, "ca", "issue", "--ca-dir", caDir, "--out", relayDir, "--role", "relay", "--name", "zone-a", "--host", "relay.stit.internal,127.0.0.1", "--ttl", "1h")
	if m := perm(t, filepath.Join(relayDir, "relay.key")); m != 0o600 {
		t.Fatalf("relay.key has mode %o", m)
	}
	raw, err := os.ReadFile(filepath.Join(relayDir, "relay.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "spiffe://stit.test/relay/zone-a" {
		t.Fatalf("identity in the certificate: %v", cert.URIs)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "relay.stit.internal" || len(cert.IPAddresses) != 1 {
		t.Fatalf("hosts: %v %v", cert.DNSNames, cert.IPAddresses)
	}
	if life := cert.NotAfter.Sub(cert.NotBefore); life > 2*time.Hour {
		t.Fatalf("--ttl 1h gave a lifetime of %s", life)
	}
	if _, err := os.Stat(filepath.Join(relayDir, "ca.crt")); err != nil {
		t.Fatal("the CA certificate was not written next to the leaf")
	}
	// --id and --file.
	mustRun(t, nil, "ca", "issue", "--ca-dir", caDir, "--out", filepath.Join(dir, "w"), "--file", "shop", "--id", "spiffe://stit.test/tenant/workshop/env/production/workload/shop-web")
	if _, err := os.Stat(filepath.Join(dir, "w", "shop.key")); err != nil {
		t.Fatal(err)
	}
	refused := map[string][]string{
		"too long lived":       {"--role", "control", "--ttl", "9000h"},
		"another trust domain": {"--id", "spiffe://other.test/control"},
		"id and role":          {"--id", "spiffe://stit.test/control", "--role", "control"},
		"invalid name":         {"--role", "relay", "--name", "Zone A"},
		"path as file name":    {"--role", "control", "--file", "../x"},
		"no role":              {},
	}
	for name, extra := range refused {
		args := append([]string{"ca", "issue", "--ca-dir", caDir, "--out", filepath.Join(dir, "refused")}, extra...)
		if code, _, _ := run(t, nil, args...); code == 0 {
			t.Errorf("%s: issued", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "x.key")); err == nil {
		t.Fatal("a key was written outside --out")
	}

	// Keys: one directory per holder, private keys 0600, a trust file that
	// loads, and nothing is ever overwritten.
	keysDir := filepath.Join(dir, "keys")
	mustRun(t, nil, "keys", "generate", "--dir", keysDir, "--trust-domain", "stit.test", "--ca", filepath.Join(caDir, "ca.crt"), "--licensing")
	for _, k := range []string{"control/grant.key", "control/lease.key", "control/revocation.key", "control/bundle.key", "control/audit.key", "signer/cosign.key", "license-signer/entitle.key", "ledger/payment.key"} {
		if m := perm(t, filepath.Join(keysDir, k)); m != 0o600 {
			t.Errorf("%s has mode %o", k, m)
		}
	}
	// The second release key is not where the control plane's keys are.
	if _, err := os.Stat(filepath.Join(keysDir, "control", "cosign.key")); err == nil {
		t.Fatal("the cosign key lies next to the control plane's keys")
	}
	trust, err := keys.LoadTrust(filepath.Join(keysDir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	if trust.TrustDomain != "stit.test" || trust.Issuer != "stit-control" || trust.BundleThreshold != 2 || len(trust.Bundle) != 2 ||
		len(trust.Audit) != 1 || len(trust.Entitle) != 1 || !strings.Contains(trust.CA, "BEGIN CERTIFICATE") {
		t.Fatalf("trust file: %+v", trust)
	}
	if _, err := trust.BundleRoot(); err != nil {
		t.Fatal(err)
	}
	rawTrust, _ := os.ReadFile(filepath.Join(keysDir, "trust.json"))
	if strings.Contains(string(rawTrust), "PRIVATE") {
		t.Fatal("the trust file contains private material")
	}
	var pins map[string]string
	rawPins, _ := os.ReadFile(filepath.Join(keysDir, "signer", "control-keys.json"))
	if err := json.Unmarshal(rawPins, &pins); err != nil || len(pins) != 1 {
		t.Fatalf("control-keys.json: %v %v", pins, err)
	}
	bundleKey, err := keys.Load(filepath.Join(keysDir, "control"), keys.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pins[bundleKey.ID]; !ok {
		t.Fatal("the signer does not pin the control plane's release key")
	}
	beforeKey, _ := os.ReadFile(filepath.Join(keysDir, "control", "grant.key"))
	if code, _, stderr := run(t, nil, "keys", "generate", "--dir", keysDir, "--trust-domain", "stit.test"); code != 1 || !strings.Contains(stderr, "not overwritten") {
		t.Fatalf("a second keys generate: exit %d %s", code, stderr)
	}
	if afterKey, _ := os.ReadFile(filepath.Join(keysDir, "control", "grant.key")); !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("a key was replaced")
	}
	if code, _, _ := run(t, nil, "keys", "generate", "--dir", filepath.Join(dir, "k2"), "--trust-domain", "other.test", "--ca", filepath.Join(caDir, "ca.crt")); code != 2 {
		t.Fatal("a CA of another trust domain was embedded")
	}

	// Connector configuration in the form the Rust side decodes.
	cfgPath := filepath.Join(dir, "connector.json")
	args := []string{"config", "connector", "--trust", filepath.Join(keysDir, "trust.json"), "--instance", "connector-1", "--tenant", "workshop", "--env", "production", "--site", "belgrade-dc",
		"--relay", "10.0.0.1:7444", "--relay", "relay-b.example:7444=relay-b.example", "--control-url", "https://control.example:9443/",
		"--cert", "/etc/stit/tls/connector.crt", "--key", "/etc/stit/tls/connector.key", "--ca", "/etc/stit/tls/ca.crt", "--state-dir", "/var/lib/stit/connector", "--out", cfgPath}
	mustRun(t, nil, args...)
	if m := perm(t, cfgPath); m != 0o600 {
		t.Fatalf("connector.json has mode %o", m)
	}
	var cfg struct {
		Instance, Tenant, Environment, Site, TrustDomain, StateDir string
		Relays                                                     []struct{ Address, ServerName string }
		Control                                                    struct{ URL, ServerName string }
		TLS                                                        struct{ Cert, Key, CA string }
		Trust                                                      struct {
			GrantIssuers  map[string]struct{ Issuer, PublicKey string }
			BundleSigners struct {
				Threshold int
				Keys      map[string]string
			}
			RevocationSigners struct {
				Threshold int
				Keys      map[string]string
			}
			LeaseKeys map[string]string
		}
		Targets            []string
		SyncWaitSeconds    int
		ProofMaxAgeSeconds int
		Tuning             map[string]any
	}
	rawCfg, _ := os.ReadFile(cfgPath)
	dec := json.NewDecoder(bytes.NewReader(rawCfg))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("connector.json: %v\n%s", err, rawCfg)
	}
	if cfg.TrustDomain != "stit.test" || cfg.Control.URL != "https://control.example:9443" || cfg.Control.ServerName != "control.stit.internal" ||
		len(cfg.Relays) != 2 || cfg.Relays[0].ServerName != "relay.stit.internal" || cfg.Relays[1].ServerName != "relay-b.example" || cfg.Relays[1].Address != "relay-b.example:7444" ||
		cfg.Trust.BundleSigners.Threshold != 2 || len(cfg.Trust.BundleSigners.Keys) != 2 || len(cfg.Trust.GrantIssuers) != 1 ||
		len(cfg.Trust.RevocationSigners.Keys) != 1 || len(cfg.Trust.LeaseKeys) != 1 || len(cfg.Targets) != 1 || cfg.Targets[0] != "site:belgrade-dc" ||
		cfg.SyncWaitSeconds != 20 || cfg.Tuning != nil {
		t.Fatalf("connector.json: %s", rawCfg)
	}
	for id, gi := range cfg.Trust.GrantIssuers {
		if gi.Issuer != "stit-control" || trust.Grant[id] != gi.PublicKey {
			t.Fatalf("grant issuer %s: %+v", id, gi)
		}
	}
	// The file holds nothing that cannot be generated again, so a second
	// run replaces it (and keeps it private); --fast adds the short
	// intervals of a development stack.
	mustRun(t, nil, append(args, "--fast")...)
	if m := perm(t, cfgPath); m != 0o600 {
		t.Fatalf("connector.json has mode %o after regeneration", m)
	}
	if rawFast, _ := os.ReadFile(cfgPath); !strings.Contains(string(rawFast), `"tuning"`) || !strings.Contains(string(rawFast), `"syncWaitSeconds": 5`) {
		t.Fatalf("--fast: %s", rawFast)
	}
	// Wrong input is a usage error.
	for name, edit := range map[string][2]string{
		"http control":  {"https://control.example:9443/", "http://control.example:9443"},
		"relay no port": {"10.0.0.1:7444", "10.0.0.1"},
		"invalid site":  {"belgrade-dc", "Belgrade DC"},
	} {
		bad := append([]string(nil), args...)
		for i := range bad {
			if bad[i] == edit[0] {
				bad[i] = edit[1]
			}
		}
		bad[len(bad)-1] = filepath.Join(dir, "bad.json")
		if code, _, _ := run(t, nil, bad...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
}

// Replacing a grant key: for a while the trust file holds both. The two sides
// that sign releases cannot be doubled the same way.
func TestTrustFileWithANewKey(t *testing.T) {
	dir := t.TempDir()
	mustRun(t, nil, "keys", "generate", "--dir", dir, "--trust-domain", "stit.test")
	first, err := keys.LoadTrust(filepath.Join(dir, "trust.json"))
	if err != nil {
		t.Fatal(err)
	}
	holder := map[string]string{}
	filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		if strings.HasSuffix(p, ".key") {
			holder[strings.TrimSuffix(filepath.Base(p), ".key")] = filepath.Dir(p)
		}
		return nil
	})
	var files []string
	save := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, p := range []string{keys.Grant, keys.Lease, keys.Revocation, keys.Bundle, keys.Audit, keys.Cosign} {
		files = append(files, save(p+".json", mustRun(t, nil, "keys", "public", "--dir", holder[p], p)))
	}
	next := filepath.Join(dir, "next")
	grant := save("grant2.json", mustRun(t, nil, "keys", "new", "--dir", next, "grant"))
	bundle := save("bundle2.json", mustRun(t, nil, "keys", "new", "--dir", next, "bundle"))
	if m := perm(t, filepath.Join(next, "grant.key")); m != 0o600 {
		t.Fatalf("grant.key has mode %o", m)
	}
	if code, _, _ := run(t, nil, "keys", "new", "--dir", next, "grant"); code != 1 {
		t.Fatal("a key was replaced")
	}
	out := filepath.Join(dir, "both.json")
	mustRun(t, nil, append([]string{"keys", "trust", "--trust-domain", "stit.test", "-o", out, grant}, files...)...)
	both, err := keys.LoadTrust(out)
	if err != nil || len(both.Grant) != 2 || len(both.Bundle) != 2 || both.BundleThreshold != 2 {
		t.Fatalf("%+v %v", both, err)
	}
	for id := range first.Grant {
		if both.Grant[id] == "" {
			t.Fatal("the key in use is missing")
		}
	}
	if code, _, stderr := run(t, nil, append([]string{"keys", "trust", "--trust-domain", "stit.test", "-o", filepath.Join(dir, "bad.json"), bundle}, files...)...); code != 1 || !strings.Contains(stderr, "more than one bundle key") {
		t.Fatalf("two keys of one side: %d %s", code, stderr)
	}
}

func TestDeviceKey(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	env := map[string]string{"STIT_HOME": home}
	first := mustRun(t, env, "device", "init")
	if !strings.Contains(first, "device key created") {
		t.Fatalf("device init: %s", first)
	}
	if m := perm(t, filepath.Join(home, "device.key")); m != 0o600 {
		t.Fatalf("device.key has mode %o", m)
	}
	pub := strings.TrimSpace(mustRun(t, env, "device", "pubkey"))
	if strings.ContainsAny(pub, " \n") || len(pub) != 43 {
		t.Fatalf("device pubkey prints more than the key: %q", pub)
	}
	// Idempotent: the key is kept.
	if again := mustRun(t, env, "device", "init"); !strings.Contains(again, "exists already") {
		t.Fatalf("second device init: %s", again)
	}
	if strings.TrimSpace(mustRun(t, env, "device", "pubkey")) != pub {
		t.Fatal("device init replaced the key")
	}
	// --home wins over the environment.
	other := filepath.Join(t.TempDir(), "other")
	mustRun(t, env, "device", "init", "--home", other)
	if strings.TrimSpace(mustRun(t, env, "device", "pubkey", "--home", other)) == pub {
		t.Fatal("--home was ignored")
	}
	// A key somebody else can read is refused.
	if err := os.Chmod(filepath.Join(home, "device.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, env, "device", "pubkey"); code == 0 {
		t.Fatal("a world-readable device key was used")
	}
}

// fakeControl records what the CLI sends.
type fakeControl struct {
	t        *testing.T
	requests []*http.Request
	bodies   []string
	answer   func(w http.ResponseWriter, r *http.Request)
}

func (f *fakeControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	buf.ReadFrom(r.Body)
	f.requests = append(f.requests, r)
	f.bodies = append(f.bodies, buf.String())
	f.answer(w, r)
}

func signedIn(t *testing.T, f *fakeControl) (map[string]string, string) {
	t.Helper()
	srv := httptest.NewServer(f) // loopback, so plain http is accepted
	t.Cleanup(srv.Close)
	home := filepath.Join(t.TempDir(), "home")
	env := map[string]string{"STIT_HOME": home}
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"subject":"mila","tenant":"workshop","groups":["dba"]}`))
	}
	out := mustRun(t, env, "login", "--control", srv.URL, "--token", "tok-1")
	if !strings.Contains(out, "signed in as mila of workshop") {
		t.Fatalf("login: %s", out)
	}
	return env, home
}

func TestLoginWithTokenAndCalls(t *testing.T) {
	f := &fakeControl{t: t}
	env, home := signedIn(t, f)
	if m := perm(t, filepath.Join(home, "token")); m != 0o600 {
		t.Fatalf("token has mode %o", m)
	}
	if got := f.requests[0]; got.URL.Path != "/v1/me" || got.Header.Get("Authorization") != "Bearer tok-1" {
		t.Fatalf("login checked the token with %s %q", got.URL.Path, got.Header.Get("Authorization"))
	}

	// A list: bearer token, the environment, no proof.
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"sessions":[{"id":"ses-1","state":"active","subject":"mila","service":"orders-db","purpose":"maintenance"}]}`))
	}
	out := mustRun(t, env, "sessions", "list", "--state", "active", "--env", "staging")
	last := f.requests[len(f.requests)-1]
	if q := last.URL.Query(); last.URL.Path != "/v1/sessions" || q.Get("state") != "active" || q.Get("environment") != "staging" || last.Header.Get(proofHeader) != "" {
		t.Fatalf("sessions list sent %s", last.URL)
	}
	if !strings.Contains(out, "ses-1") || !strings.Contains(out, "orders-db") {
		t.Fatalf("sessions list printed %q", out)
	}
	if out := mustRun(t, env, "sessions", "list", "--json"); !json.Valid([]byte(out)) {
		t.Fatalf("--json printed %q", out)
	}

	// A refusal is reported with its code and exit status 1; the token is
	// not printed.
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":{"code":"role_required","message":"an operator is required"}}`))
	}
	code, _, stderr := run(t, env, "revoke", "subject", "kosta", "--reason", "left")
	if code != 1 || !strings.Contains(stderr, "role_required") || strings.Contains(stderr, "tok-1") {
		t.Fatalf("refusal: exit %d %q", code, stderr)
	}
	if body, last := f.bodies[len(f.bodies)-1], f.requests[len(f.requests)-1]; !strings.Contains(body, `"left"`) || !strings.Contains(last.URL.Path+body, "kosta") {
		t.Fatalf("revoke subject sent %s %s", last.URL.Path, body)
	}

	// Device registration carries a proof made with the device key, bound
	// to the token.
	mustRun(t, env, "device", "init")
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"id":"dev-1","name":"laptop"}`))
	}
	mustRun(t, env, "device", "register", "--name", "laptop")
	last = f.requests[len(f.requests)-1]
	proof := last.Header.Get(proofHeader)
	if last.Method != http.MethodPost || last.URL.Path != "/v1/devices" || proof == "" {
		t.Fatalf("device register sent %s %s with proof %q", last.Method, last.URL.Path, proof)
	}
	key, err := loadDeviceKey(home)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("the proof is not a compact JWS: %q", proof)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("the proof is not signed with the device key")
	}
	var claims grant.ProofClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Audience != control.ProofAudience || claims.GrantHash != jose.Hash("tok-1") || time.Since(time.Unix(claims.IssuedAt, 0)) > time.Minute {
		t.Fatalf("proof claims: %+v", claims)
	}

	// STIT_TOKEN replaces the stored token without touching it.
	env["STIT_TOKEN"] = "tok-env"
	f.answer = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"sessions":[]}`)) }
	mustRun(t, env, "sessions", "list")
	if got := f.requests[len(f.requests)-1].Header.Get("Authorization"); got != "Bearer tok-env" {
		t.Fatalf("STIT_TOKEN ignored: %q", got)
	}
	delete(env, "STIT_TOKEN")

	// A token the control plane rejects is not stored.
	f.answer = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":{"code":"token_rejected","message":"no"}}`))
	}
	fresh := map[string]string{"STIT_HOME": filepath.Join(t.TempDir(), "fresh")}
	profile, _ := loadProfile(home)
	if code, _, _ := run(t, fresh, "login", "--control", profile.Control, "--token", "bad"); code == 0 {
		t.Fatal("a rejected token signed in")
	}
	if _, err := os.Stat(filepath.Join(fresh["STIT_HOME"], "token")); err == nil {
		t.Fatal("a rejected token was stored")
	}
}

func TestPolicyValidateOffline(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	os.WriteFile(good, examples.Workshop("target"), 0o600)
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("apiVersion: stit/v1\nkind: Nonsense\nmetadata: {tenant: workshop, environment: production, name: x}\nspec: {}\n"), 0o600)
	code, out, stderr := run(t, nil, "policy", "validate", "--offline", "--tenant", "workshop", good)
	if code != 0 || !strings.Contains(out, "valid: sha256:") {
		t.Fatalf("offline validate: exit %d %s %s", code, out, stderr)
	}
	if code, _, _ := run(t, nil, "policy", "validate", "--offline", "--tenant", "workshop", bad); code != 1 {
		t.Fatalf("an invalid policy validated: exit %d", code)
	}
	if code, _, _ := run(t, nil, "policy", "validate", "--offline", "--tenant", "workshop", filepath.Join(dir, "missing.yaml")); code != 1 {
		t.Fatalf("a missing file validated: exit %d", code)
	}
}

// The device flow against a provider that behaves as RFC 8628 describes:
// pending, slow down, then the token.
func TestDeviceFlow(t *testing.T) {
	var polls []string
	answers := []string{"authorization_pending", "slow_down", "authorization_pending", ""}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint": srv.URL + "/token", "device_authorization_endpoint": srv.URL + "/device"})
		case "/device":
			r.ParseForm()
			if r.Form.Get("client_id") != "stit-cli" || r.Form.Get("scope") != "openid profile" {
				t.Errorf("device authorization request: %v", r.Form)
			}
			w.Write([]byte(`{"device_code":"dev-code","user_code":"WDJB-MJHT","verification_uri":"https://id.example/device","expires_in":600,"interval":2}`))
		case "/token":
			r.ParseForm()
			if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || r.Form.Get("device_code") != "dev-code" || r.Form.Get("client_id") != "stit-cli" {
				t.Errorf("token request: %v", r.Form)
			}
			a := answers[len(polls)]
			polls = append(polls, a)
			if a != "" {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"error":"` + a + `"}`))
				return
			}
			w.Write([]byte(`{"access_token":"at","id_token":"the.id.token","token_type":"Bearer"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var errb bytes.Buffer
	now := time.Unix(1700000000, 0)
	e := &Env{Stdout: new(bytes.Buffer), Stderr: &errb, Getenv: func(string) string { return "" }, Now: func() time.Time { return now }}
	var slept []time.Duration
	sleep := func(d time.Duration) { slept = append(slept, d); now = now.Add(d) }
	tok, err := deviceSignIn(e, srv.Client(), srv.URL, "stit-cli", "openid profile", 5*time.Minute, sleep)
	if err != nil || tok != "the.id.token" {
		t.Fatalf("device flow: %q %v", tok, err)
	}
	// The person is told where to go and what to type; the device code is
	// not shown.
	if out := errb.String(); !strings.Contains(out, "https://id.example/device") || !strings.Contains(out, "WDJB-MJHT") || strings.Contains(out, "dev-code") {
		t.Fatalf("instructions: %s", out)
	}
	// The provider's interval is respected, and slow_down adds five seconds.
	if len(slept) != 4 || slept[0] != 2*time.Second || slept[1] != 2*time.Second || slept[2] != 7*time.Second || slept[3] != 7*time.Second {
		t.Fatalf("poll intervals: %v", slept)
	}

	// Refusal and expiry end the wait with a clear message.
	for answer, want := range map[string]string{"access_denied": "refused", "expired_token": "expired"} {
		polls, answers = nil, []string{answer}
		if _, err := deviceSignIn(e, srv.Client(), srv.URL, "stit-cli", "openid profile", 5*time.Minute, sleep); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", answer, err)
		}
	}
	// A provider that keeps saying "pending" does not hold the CLI for ever.
	polls, answers = nil, make([]string, 1000)
	for i := range answers {
		answers[i] = "authorization_pending"
	}
	if _, err := deviceSignIn(e, srv.Client(), srv.URL, "stit-cli", "openid profile", 30*time.Second, sleep); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("endless pending: %v", err)
	}
	if len(polls) > 20 {
		t.Fatalf("%d polls within 30 seconds", len(polls))
	}
	// --device needs --issuer.
	if code, _, stderr := run(t, map[string]string{"STIT_HOME": t.TempDir()}, "login", "--control", "https://control.example", "--token", "x", "--device"); code != 2 || !strings.Contains(stderr, "--device goes with --issuer") {
		t.Fatalf("--device without --issuer: %d %s", code, stderr)
	}
}

// The console shows these commands as the way back from a release.
func TestTheWayBackShownInTheConsole(t *testing.T) {
	raw, err := os.ReadFile("../../ui/src/lib/rollback.cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var shown map[string]string
	if err := json.Unmarshal(raw, &shown); err != nil {
		t.Fatal(err)
	}
	f := &fakeControl{t: t}
	env, _ := signedIn(t, f)
	for name, c := range map[string]struct{ path, body string }{
		"rolling":   {"/v1/releases/rel-42/halt", `{"reason":""}`},
		"completed": {"/v1/releases", `{"expectedStable":7,"hash":"sha256:five","note":"","revision":5,"rollbackOf":7}`},
	} {
		f.answer = func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"id":"rel-42","state":"halted","reason":"halted by operator: ","hash":"sha256:five","revision":{"hash":"sha256:five"}}`))
		}
		args := strings.Fields(shown[name])
		if len(args) == 0 || args[0] != "stit" {
			t.Fatalf("%s: %q", name, shown[name])
		}
		mustRun(t, env, args[1:]...)
		last := len(f.requests) - 1
		if r := f.requests[last]; r.Method != http.MethodPost || r.URL.Path != c.path || strings.TrimSpace(f.bodies[last]) != c.body {
			t.Errorf("%s asked %s %s with %s, want %s", name, r.Method, r.URL.Path, f.bodies[last], c.body)
		}
	}
}
