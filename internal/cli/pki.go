package cli

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/private"
)

// PaymentKey is the purpose of the payment ledger's key.
const PaymentKey = "payment"

// ---- stit ca ---------------------------------------------------------------

func caInit(e *Env, args []string) error {
	fs := e.flagSet("ca init", "ca init --dir DIR --trust-domain DOMAIN [--workloads TENANT/ENV] [--validity 87600h]")
	dir := fs.String("dir", "", "directory for ca.crt and ca.key")
	td := fs.String("trust-domain", "", "trust domain of the deployment, for example stit.example.com")
	workloads := fs.String("workloads", "", "create a CA that can only issue certificates for the applications of this organisation and environment (TENANT/ENV)")
	validity := fs.Duration("validity", 10*365*24*time.Hour, "lifetime of the CA certificate")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	if *dir == "" || *td == "" {
		return usagef("--dir and --trust-domain are required")
	}
	if *validity < 24*time.Hour {
		return usagef("--validity must be at least 24h")
	}
	var ca *identity.CA
	if *workloads != "" {
		tenant, env, _ := strings.Cut(*workloads, "/")
		ca, err = identity.NewWorkloadCA(*td, tenant, env, *validity)
	} else {
		ca, err = identity.NewCA(*td, *validity)
	}
	if err != nil {
		return err
	}
	keyPEM, err := ca.KeyPEM()
	if err != nil {
		return err
	}
	certPath, keyPath := filepath.Join(*dir, "ca.crt"), filepath.Join(*dir, "ca.key")
	if _, err := os.Stat(certPath); err == nil {
		return fmt.Errorf("%s exists already; a CA is not overwritten", certPath)
	}
	// The key first: a certificate without its key is harmless, a key
	// nobody knows about is not.
	if err := writeNew(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(certPath, ca.CertPEM(), 0o644); err != nil {
		return err
	}
	e.outf("CA of %s created\n  certificate: %s\n  private key: %s (mode 0600 - keep it offline or on the issuing host only)\n  valid until: %s\n",
		*td, certPath, keyPath, ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// loadCA reads ca.crt and ca.key from dir. The trust domain is the one in
// the certificate.
func loadCA(dir string) (*identity.CA, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "ca.key")
	if err := private.Check(keyPath); err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	td, err := trustDomainOf(certPEM)
	if err != nil {
		return nil, err
	}
	return identity.LoadCA(td, certPEM, keyPEM)
}

// trustDomainOf reads the trust domain from the URI of a CA certificate.
func trustDomainOf(certPEM []byte) (string, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return "", errors.New("the CA certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return "", err
	}
	if len(cert.URIs) != 1 || cert.URIs[0].Scheme != "spiffe" || cert.URIs[0].Host == "" {
		return "", errors.New("the CA certificate does not name a trust domain (it was not made by `stit ca init`)")
	}
	return cert.URIs[0].Host, nil
}

// idFromFlags builds an identity from --role and friends, checking that
// exactly the parts the role needs are given.
func idFromFlags(td, role, name, tenant, env, site string) (identity.ID, error) {
	need := func(what string, vals ...string) error {
		for _, v := range vals {
			if v == "" {
				return usagef("--role %s needs %s", role, what)
			}
		}
		return nil
	}
	none := func(what string, vals ...string) error {
		for _, v := range vals {
			if v != "" {
				return usagef("--role %s does not take %s", role, what)
			}
		}
		return nil
	}
	switch role {
	case identity.RoleControl:
		if err := none("--name, --tenant, --env or --site", name, tenant, env, site); err != nil {
			return identity.ID{}, err
		}
		return identity.Control(td), nil
	case identity.RoleRelay, identity.RoleSigner:
		if err := need("--name (the zone of a relay, the name of a signer)", name); err != nil {
			return identity.ID{}, err
		}
		if err := none("--tenant, --env or --site", tenant, env, site); err != nil {
			return identity.ID{}, err
		}
		return identity.ID{TrustDomain: td, Role: role, Name: name}, nil
	case identity.RoleConnector, identity.RoleAgent:
		if err := need("--tenant, --env, --site and --name", tenant, env, site, name); err != nil {
			return identity.ID{}, err
		}
		return identity.ID{TrustDomain: td, Role: role, Tenant: tenant, Environment: env, Site: site, Name: name}, nil
	case identity.RoleWorkload, identity.RoleBroker, identity.RoleGateway:
		if err := need("--tenant, --env and --name", tenant, env, name); err != nil {
			return identity.ID{}, err
		}
		if err := none("--site", site); err != nil {
			return identity.ID{}, err
		}
		return identity.ID{TrustDomain: td, Role: role, Tenant: tenant, Environment: env, Name: name}, nil
	case "":
		return identity.ID{}, usagef("--role or --id is required")
	}
	return identity.ID{}, usagef("unknown role %q (control, relay, signer, connector, agent, workload, broker, gateway)", role)
}

func caIssue(e *Env, args []string) error {
	fs := e.flagSet("ca issue", "ca issue --ca-dir DIR --out DIR [--file NAME] (--id SPIFFE-ID | --role ROLE [--name N] [--tenant T] [--env E] [--site S]) [--host NAME,...] [--ttl 720h]")
	caDir := fs.String("ca-dir", "", "directory with ca.crt and ca.key")
	out := fs.String("out", "", "directory for the certificate, its key and ca.crt")
	file := fs.String("file", "", "base name of the files (default: the role)")
	rawID := fs.String("id", "", "complete SPIFFE id, instead of --role and its parts")
	role := fs.String("role", "", "control, relay, signer, connector, agent, workload, broker or gateway")
	name := fs.String("name", "", "instance name (relay: the zone)")
	tenant := fs.String("tenant", "", "organisation")
	env := fs.String("env", "", "environment")
	site := fs.String("site", "", "site (connector, agent)")
	var hosts list
	fs.Var(&hosts, "host", "DNS names and IP addresses the holder listens on (repeatable or comma separated)")
	ttl := fs.Duration("ttl", identity.MaxLeafTTL, "lifetime of the certificate (at most 720h)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	if *caDir == "" || *out == "" {
		return usagef("--ca-dir and --out are required")
	}
	ca, err := loadCA(*caDir)
	if err != nil {
		return err
	}
	var id identity.ID
	if *rawID != "" {
		if *role != "" || *name != "" || *tenant != "" || *env != "" || *site != "" {
			return usagef("--id replaces --role, --name, --tenant, --env and --site")
		}
		if id, err = identity.Parse(*rawID); err != nil {
			return usagef("--id: %v", err)
		}
		if id.TrustDomain != ca.TrustDomain {
			return usagef("--id is of trust domain %s, the CA is of %s", id.TrustDomain, ca.TrustDomain)
		}
	} else if id, err = idFromFlags(ca.TrustDomain, *role, *name, *tenant, *env, *site); err != nil {
		return err
	}
	if _, err := identity.Parse(id.String()); err != nil {
		return usagef("%s is not a valid identity: names may contain a-z, 0-9, '-', '.' and '_'", id)
	}
	if *ttl <= 0 || *ttl > identity.MaxLeafTTL {
		return usagef("--ttl must be between 1s and %s: identities are short lived and rotated", identity.MaxLeafTTL)
	}
	if remaining := time.Until(ca.Cert.NotAfter); remaining < *ttl {
		return fmt.Errorf("the CA expires in %s, before the certificate would", remaining.Round(time.Hour))
	}
	leaf, err := ca.Issue(id, *ttl, hosts...)
	if err != nil {
		return err
	}
	base := *file
	if base == "" {
		base = id.Role
	}
	if base != filepath.Base(base) {
		return usagef("--file is a plain file name")
	}
	cert, key, caPath, err := leaf.WriteFiles(*out, base, ca.CertPEM())
	if err != nil {
		return err
	}
	e.outf("issued %s\n  certificate: %s\n  private key: %s (mode 0600)\n  CA:          %s\n  valid until: %s\n",
		id, cert, key, caPath, e.Now().Add(*ttl).UTC().Format(time.RFC3339))
	return nil
}

// ---- stit keys -------------------------------------------------------------

func writeJSON(path string, v any, mode os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), mode)
}

func keysGenerate(e *Env, args []string) error {
	fs := e.flagSet("keys generate", "keys generate --dir DIR --trust-domain DOMAIN [--issuer stit-control] [--ca ca.crt] [--licensing]")
	dir := fs.String("dir", "", "output directory")
	td := fs.String("trust-domain", "", "trust domain of the deployment")
	issuer := fs.String("issuer", "stit-control", "grant issuer id (must equal `issuer` in the control plane's configuration)")
	caFile := fs.String("ca", "", "CA certificate to embed in the trust file (clients then need nothing else)")
	licensing := fs.Bool("licensing", false, "also create the keys of the licence signer and the payment ledger")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	if *dir == "" || *td == "" {
		return usagef("--dir and --trust-domain are required")
	}
	var caPEM []byte
	if *caFile != "" {
		if caPEM, err = os.ReadFile(*caFile); err != nil {
			return err
		}
		caTD, err := trustDomainOf(caPEM)
		if err != nil {
			return err
		}
		if caTD != *td {
			return usagef("the CA is of trust domain %s, not %s", caTD, *td)
		}
	}
	// Each holder gets its own directory: the second bundle key never lies
	// next to the first.
	controlDir, signerDir := filepath.Join(*dir, "control"), filepath.Join(*dir, "signer")
	licenseDir, ledgerDir := filepath.Join(*dir, "license-signer"), filepath.Join(*dir, "ledger")
	type spec struct {
		dir, purpose string
		key          *keys.Key
	}
	specs := []*spec{
		{dir: controlDir, purpose: keys.Grant}, {dir: controlDir, purpose: keys.Lease}, {dir: controlDir, purpose: keys.Revocation},
		{dir: controlDir, purpose: keys.Bundle}, {dir: controlDir, purpose: keys.Audit}, {dir: signerDir, purpose: keys.Cosign},
	}
	if *licensing {
		specs = append(specs, &spec{dir: licenseDir, purpose: keys.Entitle}, &spec{dir: ledgerDir, purpose: PaymentKey})
	}
	// Nothing is written unless everything can be: an existing key is never
	// replaced, because every instance pins the old one.
	for _, s := range specs {
		p := filepath.Join(s.dir, s.purpose+".key")
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s exists already; keys are not overwritten (rotate by generating into a new directory and distributing the new trust file first)", p)
		}
	}
	by := map[string]*keys.Key{}
	for _, s := range specs {
		if s.key, err = keys.Generate(s.purpose); err != nil {
			return err
		}
		if err := s.key.Save(s.dir); err != nil {
			return err
		}
		by[s.purpose] = s.key
	}
	trust := keys.NewTrust(*td, *issuer, by[keys.Grant], by[keys.Lease], by[keys.Revocation], by[keys.Bundle], by[keys.Cosign])
	trust.Audit = map[string]string{by[keys.Audit].ID: jose.B64(by[keys.Audit].Public())}
	if *licensing {
		trust.Entitle = map[string]string{by[keys.Entitle].ID: jose.B64(by[keys.Entitle].Public())}
	}
	trust.CA = string(caPEM)
	trustPath := filepath.Join(*dir, "trust.json")
	if err := trust.Save(trustPath); err != nil {
		return err
	}
	controlKeys := filepath.Join(signerDir, "control-keys.json")
	if err := writeJSON(controlKeys, map[string]string{by[keys.Bundle].ID: jose.B64(by[keys.Bundle].Public())}, 0o644); err != nil {
		return err
	}
	e.outf("key set of %s created (issuer %q)\n", *td, *issuer)
	e.outf("  control plane keys: %s (grant, lease, revocation, bundle, audit; mode 0600)\n", controlDir)
	e.outf("  signer key:         %s (cosign.key; goes to the signer's host only)\n", signerDir)
	e.outf("  signer pins:        %s (public: the control plane's release key)\n", controlKeys)
	if *licensing {
		ledgerKeys := filepath.Join(licenseDir, "ledger-keys.json")
		if err := writeJSON(ledgerKeys, map[string]string{by[PaymentKey].ID: jose.B64(by[PaymentKey].Public())}, 0o644); err != nil {
			return err
		}
		e.outf("  licence signer key: %s (entitle.key; pins %s)\n", licenseDir, ledgerKeys)
		e.outf("  payment ledger key: %s (payment.key)\n", ledgerDir)
	}
	e.outf("  trust file:         %s (public; install it on every instance and hand it to users)\n", trustPath)
	if len(caPEM) == 0 {
		e.outf("note: the trust file does not embed the CA; pass --ca to let clients verify relays with it alone\n")
	}
	return nil
}

// ---- stit config connector --------------------------------------------------

// instanceTrust is the pinned key set in the form the Rust side reads
// (agent/README.md).
func instanceTrust(t *keys.Trust, withGrants bool) map[string]any {
	out := map[string]any{
		"bundleSigners":     map[string]any{"threshold": t.BundleThreshold, "keys": t.Bundle},
		"revocationSigners": map[string]any{"threshold": 1, "keys": t.Revocation},
		"leaseKeys":         t.Lease,
	}
	if withGrants {
		issuers := map[string]any{}
		for kid, pub := range t.Grant {
			issuers[kid] = map[string]any{"issuer": t.Issuer, "publicKey": pub}
		}
		out["grantIssuers"] = issuers
	}
	return out
}

func configConnector(e *Env, args []string) error {
	fs := e.flagSet("config connector", "config connector --trust trust.json --instance NAME --tenant T --env E --site S --relay HOST:PORT[=SERVERNAME]... --control-url URL --cert F --key F --ca F --state-dir DIR --out FILE [--kind connector|agent]")
	kind := fs.String("kind", "connector", "connector or agent")
	trustFile := fs.String("trust", "", "trust file written by `stit keys generate`")
	instance := fs.String("instance", "", "instance name (as in its certificate)")
	tenant := fs.String("tenant", "", "organisation")
	env := fs.String("env", "", "environment")
	site := fs.String("site", "", "site")
	var relays list
	fs.Var(&relays, "relay", "tunnel address of a relay, optionally with the DNS name in its certificate: HOST:PORT[=SERVERNAME] (repeatable)")
	controlURL := fs.String("control-url", "", "base URL of the control plane's instance API")
	controlName := fs.String("control-server-name", "control.stit.internal", "DNS name in the control plane's certificate")
	cert := fs.String("cert", "", "certificate of the instance")
	key := fs.String("key", "", "private key of the instance")
	ca := fs.String("ca", "", "CA certificate")
	stateDir := fs.String("state-dir", "", "state directory of the instance")
	out := fs.String("out", "", "file to write (mode 0600)")
	syncWait := fs.Int("sync-wait", 20, "long-poll duration of the control channel in seconds")
	fast := fs.Bool("fast", false, "short intervals for a development stack on one machine")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	for flagName, v := range map[string]string{"--trust": *trustFile, "--instance": *instance, "--tenant": *tenant, "--env": *env, "--site": *site,
		"--control-url": *controlURL, "--cert": *cert, "--key": *key, "--ca": *ca, "--state-dir": *stateDir, "--out": *out} {
		if v == "" {
			return usagef("%s is required", flagName)
		}
	}
	if *kind != "connector" && *kind != "agent" {
		return usagef("--kind is connector or agent")
	}
	if *kind == "connector" && len(relays) == 0 {
		return usagef("a connector needs at least one --relay")
	}
	if !strings.HasPrefix(*controlURL, "https://") {
		return usagef("--control-url must be an https URL")
	}
	if *syncWait < 1 || *syncWait > 20 {
		return usagef("--sync-wait must be between 1 and 20: it has to stay below a third of the lease lifetime")
	}
	t, err := keys.LoadTrust(*trustFile)
	if err != nil {
		return err
	}
	if _, err := t.BundleRoot(); err != nil {
		return fmt.Errorf("%s: %w", *trustFile, err)
	}
	id := identity.ID{TrustDomain: t.TrustDomain, Role: *kind, Tenant: *tenant, Environment: *env, Site: *site, Name: *instance}
	if _, err := identity.Parse(id.String()); err != nil {
		return usagef("%s is not a valid identity", id)
	}
	cfg := map[string]any{
		"instance": *instance, "tenant": *tenant, "environment": *env, "site": *site, "trustDomain": t.TrustDomain,
		"control":  map[string]any{"url": strings.TrimSuffix(*controlURL, "/"), "serverName": *controlName},
		"tls":      map[string]any{"cert": *cert, "key": *key, "ca": *ca},
		"trust":    instanceTrust(t, *kind == "connector"),
		"stateDir": *stateDir, "targets": []string{"site:" + *site},
		"syncWaitSeconds": *syncWait,
	}
	if *kind == "connector" {
		var rs []map[string]any
		for _, r := range relays {
			addr, serverName, ok := strings.Cut(r, "=")
			if !ok {
				serverName = "relay.stit.internal"
			}
			if !strings.Contains(addr, ":") || serverName == "" {
				return usagef("--relay %q: expected HOST:PORT[=SERVERNAME]", r)
			}
			rs = append(rs, map[string]any{"address": addr, "serverName": serverName})
		}
		cfg["relays"] = rs
		cfg["proofMaxAgeSeconds"] = 30
	}
	if *fast {
		cfg["syncWaitSeconds"] = 5
		if *kind == "connector" {
			cfg["tuning"] = map[string]any{"enforceIntervalMillis": 100, "syncMinIntervalMillis": 100, "redialMinMillis": 200, "redialMaxMillis": 1000, "shutdownGraceSeconds": 1}
		}
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := writeSecret(*out, append(raw, '\n')); err != nil {
		return err
	}
	e.outf("%s configuration of %s written to %s\n", *kind, id, *out)
	return nil
}
