// Package config defines the configuration file of every STIT service
// binary and loads it.
//
// The format is YAML, decoded strictly: an unknown or misspelled key is an
// error, not a silently ignored setting. Secrets never have to be written
// into a file: each binary documents the environment variables that override
// or supply them (see ApplyEnv of each type), and a file that contains a
// secret anyway is only read when others cannot read it.
//
// Commented examples of every file live in deploy/config/.
package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/brstic/stit/internal/keys"
)

// Duration is a time.Duration written as "15m", "90s", "250ms".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return fmt.Errorf("line %d: a duration such as \"15m\" is expected", n.Line)
	}
	v, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil || v < 0 {
		return fmt.Errorf("line %d: %q is not a duration (examples: 30s, 15m, 1h)", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// Or returns the value, or def when it is zero.
func (d Duration) Or(def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return time.Duration(d)
}

// Load reads a YAML configuration file into v. Unknown keys, several
// documents in one file and an empty file are errors.
func Load(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := Parse(raw, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Parse decodes YAML strictly into v.
func Parse(raw []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("the configuration is empty")
		}
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("the configuration must be a single YAML document")
	}
	return nil
}

// Getenv is how environment overrides are read; tests replace it.
type Getenv func(string) string

// problems collects validation errors so that a broken file is reported in
// one go instead of one key per start attempt.
type problems []string

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Sprintf(format, a...)) }

func (p *problems) require(key, value string) {
	if strings.TrimSpace(value) == "" {
		p.add("%s is required", key)
	}
}

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return errors.New("invalid configuration: " + strings.Join(p, "; "))
}

// TLSFiles names a certificate, its private key and the CA that peers must
// chain to. Which of the three a listener or client needs is stated where
// the type is used.
type TLSFiles struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
	CA   string `yaml:"ca"`
}

// Set reports whether a certificate and key are configured.
func (t TLSFiles) Set() bool { return t.Cert != "" && t.Key != "" }

func (t TLSFiles) check(p *problems, key string, needCA bool) {
	p.require(key+".cert", t.Cert)
	p.require(key+".key", t.Key)
	if needCA {
		p.require(key+".ca", t.CA)
	}
}

// Store selects a database.
type Store struct {
	// Driver is "postgres" or "memory". Memory keeps nothing across a
	// restart and is meant for evaluation.
	Driver string `yaml:"driver"`
	// URL is the PostgreSQL connection string. Prefer the environment
	// variable the binary documents (STIT_DATABASE_URL) so that the password
	// is not in a file.
	URL string `yaml:"url"`
	// AppRole is the unprivileged role every transaction switches to
	// ("stit_app", created by the migrations). Set it to "none" when the
	// connection already logs in as that role.
	AppRole string `yaml:"appRole"`
	// Migrate applies pending migrations at start. It needs a connection
	// that owns the schema; leave it off and run the migrate subcommand
	// from a deployment job otherwise.
	Migrate bool `yaml:"migrate"`
}

// check validates the store; envVar is the variable that carries the URL of
// this binary, named in the message because that is where it belongs.
func (s *Store) check(p *problems, key, envVar string) {
	switch s.Driver {
	case "memory":
	case "postgres":
		if s.URL == "" {
			p.add("the postgres driver needs the database URL: set the environment variable %s (or %s.url)", envVar, key)
		}
	default:
		p.add("%s.driver must be \"postgres\" or \"memory\"", key)
	}
}

// Vault keeps signing keys in HashiCorp Vault's (or OpenBao's) transit
// engine instead of files: the private keys never leave Vault. The token
// comes from STIT_VAULT_TOKEN only.
type Vault struct {
	Address string `yaml:"address"`
	// Mount is the transit mount (default "transit").
	Mount string `yaml:"mount"`
	// Keys maps a key purpose (grant, lease, revocation, bundle, audit,
	// cosign, entitle) to the transit key name. A purpose not listed is
	// read from the key directory.
	Keys  map[string]string `yaml:"keys"`
	Token string            `yaml:"-"`
}

// HSM keeps signing keys in a PKCS#11 device behind the stit-hsm process on
// this host.
type HSM struct {
	// Socket is stit-hsm's Unix socket.
	Socket string `yaml:"socket"`
	// Keys maps a key purpose to the name the key has in stit-hsm.
	Keys map[string]string `yaml:"keys"`
}

func (h *HSM) check(p *problems, key string, v *Vault) {
	if h == nil {
		return
	}
	p.require(key+".socket", h.Socket)
	for purpose, name := range h.Keys {
		if name == "" {
			p.add("%s.keys.%s names no key", key, purpose)
		}
		if v != nil && v.Keys[purpose] != "" {
			p.add("the %s key is named in both hsm and vault", purpose)
		}
	}
}

// remote reports whether every purpose is kept in Vault or the HSM.
func remote(v *Vault, h *HSM, purposes ...string) bool {
	for _, p := range purposes {
		if (v == nil || v.Keys[p] == "") && (h == nil || h.Keys[p] == "") {
			return false
		}
	}
	return true
}

func (v *Vault) check(p *problems, key string) {
	if v == nil {
		return
	}
	if u, err := url.Parse(v.Address); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		p.add("%s.address must be an http(s) URL", key)
	}
	if v.Token == "" {
		p.add("%s needs STIT_VAULT_TOKEN", key)
	}
	for purpose, name := range v.Keys {
		if name == "" {
			p.add("%s.keys.%s names no key", key, purpose)
		}
	}
}

// Tracing configures OpenTelemetry trace export (OTLP over HTTP, JSON).
// Empty OTLPEndpoint turns it off.
type Tracing struct {
	// OTLPEndpoint is the collector's base URL, e.g. http://otel-collector:4318.
	OTLPEndpoint string `yaml:"otlpEndpoint"`
	// SampleRatio is the share of new traces recorded (default 1).
	SampleRatio *float64 `yaml:"sampleRatio"`
}

func (t Tracing) check(p *problems) {
	if t.OTLPEndpoint != "" {
		if u, err := url.Parse(t.OTLPEndpoint); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			p.add("tracing.otlpEndpoint must be an http or https URL")
		}
	}
	if t.SampleRatio != nil && (*t.SampleRatio < 0 || *t.SampleRatio > 1) {
		p.add("tracing.sampleRatio must be between 0 and 1")
	}
}

// Ratio returns the sampling ratio (default 1).
func (t Tracing) Ratio() float64 {
	if t.SampleRatio == nil {
		return 1
	}
	return *t.SampleRatio
}

// Health configures the plain HTTP listener for liveness and readiness
// probes. It serves nothing else and is off when Listen is empty.
type Health struct {
	Listen string `yaml:"listen"`
}

// OIDC pins the identity provider whose tokens are accepted.
type OIDC struct {
	// Issuer is the issuer URL; its discovery document and key set are
	// fetched from there, never from a token.
	Issuer string `yaml:"issuer"`
	// Audience is the client id tokens must be issued for.
	Audience string `yaml:"audience"`
	// DefaultRisk is used when the provider sends no risk signal. Empty
	// treats an absent signal as unknown, which policy treats as high.
	DefaultRisk string `yaml:"defaultRisk"`
	// CA is a PEM file with the CA of the issuer's HTTPS certificate, for
	// providers that are not signed by a public CA. Empty uses the system
	// roots.
	CA string `yaml:"ca"`
}

func (o OIDC) check(p *problems, key string) {
	p.require(key+".issuer", o.Issuer)
	p.require(key+".audience", o.Audience)
	if o.Issuer != "" {
		if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			p.add("%s.issuer must be an https URL", key)
		}
	}
	switch o.DefaultRisk {
	case "", "low", "medium", "high":
	default:
		p.add("%s.defaultRisk must be low, medium or high", key)
	}
}

func checkListen(p *problems, key, addr string) {
	if addr == "" {
		p.add("%s is required", key)
		return
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		p.add("%s must be host:port (got %q)", key, addr)
	}
}

// IsLoopback reports whether a listen address is bound to the loopback
// interface only.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkName(p *problems, key, v string) {
	if v == "" {
		p.add("%s is required", key)
		return
	}
	if len(v) > 63 {
		p.add("%s is too long", key)
		return
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			p.add("%s may only contain a-z, 0-9, '-', '.' and '_' (got %q)", key, v)
			return
		}
	}
}

func checkHTTPSURL(p *problems, key, v string) {
	if v == "" {
		p.add("%s is required", key)
		return
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		p.add("%s must be an https base URL without a path (got %q)", key, v)
	}
}

// ---- stit-control ----------------------------------------------------------

// Listener is an address with the certificate served on it.
type Listener struct {
	Listen string   `yaml:"listen"`
	TLS    TLSFiles `yaml:"tls"`
}

// Tenant names an organisation and the environments whose rollouts and audit
// trail the background loops look after.
type Tenant struct {
	Name         string   `yaml:"name"`
	Environments []string `yaml:"environments"`
	// Owner is who answers for the organisation: a team or an address.
	Owner string `yaml:"owner"`
	// Region is where its data has to stay. The control plane does not start
	// for an organisation of another region than its own.
	Region string `yaml:"region"`
	// RetentionDays replaces audit.retentionDays for this organisation; 0
	// here keeps everything.
	RetentionDays *int `yaml:"retentionDays"`
	// SCIMTokenSHA256 turns on SCIM provisioning for the organisation: the
	// hex SHA-256 of the bearer token its identity provider sends
	// (`printf %s "$TOKEN" | sha256sum`). The token itself is never stored.
	SCIMTokenSHA256 string `yaml:"scimTokenSHA256"`
}

// DevUser is a person of the development identity provider.
type DevUser struct {
	Subject   string   `yaml:"subject"`
	Name      string   `yaml:"name"`
	Tenant    string   `yaml:"tenant"`
	Groups    []string `yaml:"groups"`
	Roles     []string `yaml:"roles"`
	StitRoles []string `yaml:"stitRoles"`
	// AMR lists authentication methods; "hwk" stands for a passkey.
	AMR  []string `yaml:"amr"`
	Risk string   `yaml:"risk"`
}

// Control is the configuration of stit-control.
//
// Environment: STIT_DATABASE_URL overrides store.url;
// STIT_OUTBOX_WEBHOOK_SECRET supplies the key that signs outbox deliveries.
type Control struct {
	TrustDomain string `yaml:"trustDomain"`
	// Region is where this control plane and its database are.
	Region string `yaml:"region"`
	// Issuer is the grant issuer id enforcement points pin. It must equal
	// the issuer in the trust file.
	Issuer string `yaml:"issuer"`
	Store  Store  `yaml:"store"`
	Keys   struct {
		// Dir holds grant.key, lease.key, revocation.key, bundle.key and
		// audit.key (mode 0600), as written by `stit keys generate`.
		Dir string `yaml:"dir"`
		// Vault, when set, holds the keys it names instead of Dir.
		Vault *Vault `yaml:"vault"`
		// HSM, when set, holds the keys it names instead of Dir.
		HSM *HSM `yaml:"hsm"`
	} `yaml:"keys"`
	// API is the user API: bearer authenticated, served with TLS. The
	// certificate is whatever browsers and the CLI should trust; the CA
	// member is not used.
	API Listener `yaml:"api"`
	// Instance is the API of enforcement points and workloads: mutual TLS
	// with the deployment CA; the caller is identified by its certificate.
	Instance Listener `yaml:"instance"`
	Auth     struct {
		OIDC OIDC `yaml:"oidc"`
	} `yaml:"auth"`
	Signer struct {
		// URL is the base URL of stit-signer.
		URL string `yaml:"url"`
		// Name, when set, is the name the signer's certificate must carry
		// (spiffe://<trustDomain>/signer/<name>).
		Name string `yaml:"name"`
	} `yaml:"signer"`
	// Relays are the client addresses of the relays, handed to users with a
	// session.
	Relays  []string `yaml:"relays"`
	Tenants []Tenant `yaml:"tenants"`
	Audit   struct {
		// AnchorDir is where signed checkpoints of the audit chain are
		// appended. Put it on storage the database administrators cannot
		// write. Empty disables checkpoints.
		AnchorDir string `yaml:"anchorDir"`
		// AnchorS3 keeps them in a bucket with Object Lock instead.
		AnchorS3           *AnchorS3 `yaml:"anchorS3"`
		CheckpointInterval Duration  `yaml:"checkpointInterval"`
		// FormerKeys are the public halves of audit keys that were
		// replaced (key id to base64url, as in the trust file).
		FormerKeys map[string]string `yaml:"formerKeys"`
		// RetentionDays deletes audit events older than this many days,
		// up to an anchored checkpoint (at least 30; 0 keeps everything).
		// Needs an anchor: the checkpoints vouch for the deleted part.
		RetentionDays int `yaml:"retentionDays"`
		// Export copies the whole trail to a SIEM.
		Export AuditExport `yaml:"export"`
	} `yaml:"audit"`
	Outbox struct {
		// Sink is "log" (one JSON log line per message) or "webhook".
		Sink     string   `yaml:"sink"`
		Interval Duration `yaml:"interval"`
		Webhook  struct {
			URL string `yaml:"url"`
		} `yaml:"webhook"`
		// WebhookSecret comes from STIT_OUTBOX_WEBHOOK_SECRET only.
		WebhookSecret string `yaml:"-"`
	} `yaml:"outbox"`
	Rollout struct {
		Stages       []int    `yaml:"stages"`
		Soak         Duration `yaml:"soak"`
		SilenceHalt  Duration `yaml:"silenceHalt"`
		TickInterval Duration `yaml:"tickInterval"`
	} `yaml:"rollout"`
	BundleTTL           Duration `yaml:"bundleTTL"`
	LeaseTTL            Duration `yaml:"leaseTTL"`
	PrivilegedFreshness Duration `yaml:"privilegedFreshness"`
	MinAgentVersion     string   `yaml:"minAgentVersion"`
	MaxDelegationDepth  int      `yaml:"maxDelegationDepth"`
	Health              Health   `yaml:"health"`
	Tracing             Tracing  `yaml:"tracing"`
	// WebAuthn turns on passkey step-up for privileged changes: the
	// relying party id is the console's host, origins its URLs.
	WebAuthn *struct {
		RPID          string   `yaml:"rpID"`
		RPDisplayName string   `yaml:"rpDisplayName"`
		RPOrigins     []string `yaml:"rpOrigins"`
		// HardwareKeys is how many hardware keys a person must have
		// registered to approve and release policy (0: no rule).
		HardwareKeys int `yaml:"hardwareKeys"`
		// Required: administrators confirm changes and emergency access
		// with a passkey in STIT; the provider's amr claim is not enough.
		Required bool `yaml:"required"`
		// Attestation: a key counts as a hardware key only if its maker
		// vouches for it.
		Attestation *KeyAttestation `yaml:"attestation"`
	} `yaml:"webauthn"`
	// Approvals serves the page on which operations are approved, on a
	// listener and an origin of its own. With it operations are approved
	// there and nowhere else. Needs webauthn.
	Approvals struct {
		Listener `yaml:",inline"`
		// Origin is what browsers call the page, for example
		// https://approve.example.internal: webauthn.rpID or a name under
		// it, and not one of webauthn.rpOrigins.
		Origin string `yaml:"origin"`
	} `yaml:"approvals"`
	// Dev is read only when the binary runs with --dev.
	Dev struct {
		// Users replaces the built-in Workshop people.
		Users []DevUser `yaml:"users"`
		// TokenTTL is the lifetime of development tokens (default 1h).
		TokenTTL Duration `yaml:"tokenTTL"`
		// ClientID is the OIDC client id of the CLI (default "stit-cli").
		ClientID string `yaml:"clientID"`
	} `yaml:"dev"`
}

// AuditExport says where the audit trail goes. Events that have not arrived
// there are not deleted under retention.
type AuditExport struct {
	// Format is "ndjson" or "splunk-hec" (both to URL), "syslog" (RFC 5424
	// over TLS, to Address), or empty for no export.
	Format  string `yaml:"format"`
	URL     string `yaml:"url"`
	Address string `yaml:"address"`
	// TLS names the CA of the receiver (default: the system's) and an
	// optional client certificate.
	TLS        TLSFiles `yaml:"tls"`
	Interval   Duration `yaml:"interval"`
	MaxMessage int      `yaml:"maxMessage"`
	// Authorization is the header's value; from STIT_AUDIT_EXPORT_AUTHORIZATION
	// only.
	Authorization string `yaml:"-"`
}

func (e AuditExport) check(p *problems) {
	switch e.Format {
	case "":
	case "ndjson", "splunk-hec":
		if u, err := url.Parse(e.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			p.add("audit.export.url must be an https URL")
		}
		if e.Format == "splunk-hec" && e.Authorization == "" {
			p.add("the splunk-hec format needs STIT_AUDIT_EXPORT_AUTHORIZATION (\"Splunk <token>\")")
		}
	case "syslog":
		if h, port, err := net.SplitHostPort(e.Address); err != nil || h == "" || port == "" {
			p.add("audit.export.address must be host:port")
		}
	default:
		p.add("audit.export.format must be \"ndjson\", \"splunk-hec\" or \"syslog\"")
	}
	if (e.TLS.Cert == "") != (e.TLS.Key == "") {
		p.add("audit.export.tls needs both cert and key, or neither")
	}
	if e.MaxMessage != 0 && e.MaxMessage < 1024 {
		p.add("audit.export.maxMessage must be at least 1024")
	}
}

// Retention is how many days the audit events of an organisation are kept (0:
// for ever).
func (c *Control) Retention(tenant string) int {
	for _, t := range c.Tenants {
		if t.Name == tenant && t.RetentionDays != nil {
			return *t.RetentionDays
		}
	}
	return c.Audit.RetentionDays
}

// AnchorS3 is a bucket with Object Lock for the checkpoints of the audit trail.
type AnchorS3 struct {
	// URL is the bucket: https://s3.example.com/bucket or
	// https://bucket.s3.example.com.
	URL    string `yaml:"url"`
	Region string `yaml:"region"`
	Prefix string `yaml:"prefix"`
	// LockDays is how long nobody can delete a checkpoint.
	LockDays int `yaml:"lockDays"`
	// CA is the CA of the store's certificate (default: the system's).
	CA string `yaml:"ca"`
	// From STIT_AUDIT_S3_ACCESS_KEY and STIT_AUDIT_S3_SECRET_KEY only.
	AccessKey string `yaml:"-"`
	SecretKey string `yaml:"-"`
}

var s3Prefix = regexp.MustCompile(`^([A-Za-z0-9_-][A-Za-z0-9._-]*/)*$`)

func (s *AnchorS3) check(p *problems, retentionDays int) {
	if u, err := url.Parse(s.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
		p.add("audit.anchorS3.url must be the https URL of a bucket")
	}
	p.require("audit.anchorS3.region", s.Region)
	if !s3Prefix.MatchString(s.Prefix) {
		p.add("audit.anchorS3.prefix must be empty or end in \"/\"")
	}
	// The checkpoint at the edge of what was deleted has to be there still.
	if s.LockDays < 30 || s.LockDays <= retentionDays {
		p.add("audit.anchorS3.lockDays must be at least 30 and more than every retentionDays")
	}
	if s.AccessKey == "" || s.SecretKey == "" {
		p.add("audit.anchorS3 needs STIT_AUDIT_S3_ACCESS_KEY and STIT_AUDIT_S3_SECRET_KEY")
	}
}

// ApplyEnv applies the environment overrides.
func (c *Control) ApplyEnv(env Getenv) {
	if v := env("STIT_DATABASE_URL"); v != "" {
		c.Store.URL = v
	}
	c.Outbox.WebhookSecret = env("STIT_OUTBOX_WEBHOOK_SECRET")
	c.Audit.Export.Authorization = env("STIT_AUDIT_EXPORT_AUTHORIZATION")
	if s := c.Audit.AnchorS3; s != nil {
		s.AccessKey, s.SecretKey = env("STIT_AUDIT_S3_ACCESS_KEY"), env("STIT_AUDIT_S3_SECRET_KEY")
	}
	if c.Keys.Vault != nil {
		c.Keys.Vault.Token = env("STIT_VAULT_TOKEN")
	}
}

// Validate checks the configuration. dev is true when the binary was started
// with --dev.
func (c *Control) Validate(dev bool) error {
	var p problems
	checkName(&p, "trustDomain", c.TrustDomain)
	c.Tracing.check(&p)
	if w := c.WebAuthn; w != nil && (w.HardwareKeys < 0 || w.HardwareKeys == 1 || w.HardwareKeys > 5) {
		p.add("webauthn.hardwareKeys must be 0 (no rule) or from 2 to 5")
	}
	if w := c.WebAuthn; w != nil && w.Attestation != nil {
		a := w.Attestation
		p.require("webauthn.attestation.roots", a.Roots)
		if len(a.Models) == 0 {
			p.add("webauthn.attestation.models must name the models of keys that count")
		}
		if w.HardwareKeys == 0 {
			p.add("webauthn.attestation has an effect only with webauthn.hardwareKeys")
		}
	}
	c.Keys.Vault.check(&p, "keys.vault")
	c.Keys.HSM.check(&p, "keys.hsm", c.Keys.Vault)
	longest := 0
	retention := func(key string, r int) {
		if r != 0 && (r < 30 || c.Audit.AnchorDir == "" && c.Audit.AnchorS3 == nil) {
			p.add("%s must be 0 or at least 30, and needs audit.anchorDir or audit.anchorS3", key)
		}
		longest = max(longest, r)
	}
	retention("audit.retentionDays", c.Audit.RetentionDays)
	for i, t := range c.Tenants {
		if t.RetentionDays != nil {
			retention(fmt.Sprintf("tenants[%d].retentionDays", i), *t.RetentionDays)
		}
	}
	if s := c.Audit.AnchorS3; s != nil {
		if c.Audit.AnchorDir != "" {
			p.add("audit.anchorDir and audit.anchorS3 exclude each other")
		}
		s.check(&p, longest)
	}
	if _, err := keys.Publics(c.Audit.FormerKeys); err != nil {
		p.add("audit.formerKeys: %v", err)
	}
	c.Audit.Export.check(&p)
	c.Store.check(&p, "store", "STIT_DATABASE_URL")
	if !remote(c.Keys.Vault, c.Keys.HSM, "grant", "lease", "revocation", "bundle", "audit") {
		p.require("keys.dir", c.Keys.Dir)
	}
	checkListen(&p, "api.listen", c.API.Listen)
	checkListen(&p, "instance.listen", c.Instance.Listen)
	c.Instance.TLS.check(&p, "instance.tls", true)
	if dev {
		// The development identity provider signs in whoever asks.
		if c.API.Listen != "" && !IsLoopback(c.API.Listen) {
			p.add("--dev requires api.listen on a loopback address (got %q): the development identity provider has no passwords", c.API.Listen)
		}
		if c.API.TLS.Cert != "" || c.API.TLS.Key != "" {
			c.API.TLS.check(&p, "api.tls", false)
		}
	} else {
		c.API.TLS.check(&p, "api.tls", false)
		c.Auth.OIDC.check(&p, "auth.oidc")
		if len(c.Dev.Users) > 0 {
			p.add("dev.users is only allowed together with --dev")
		}
	}
	checkHTTPSURL(&p, "signer.url", c.Signer.URL)
	if c.Signer.Name != "" {
		checkName(&p, "signer.name", c.Signer.Name)
	}
	seen := map[string]bool{}
	for i, t := range c.Tenants {
		key := fmt.Sprintf("tenants[%d]", i)
		checkName(&p, key+".name", t.Name)
		if seen[t.Name] {
			p.add("%s.name %q is listed twice", key, t.Name)
		}
		seen[t.Name] = true
		if t.Region != c.Region && t.Region != "" {
			p.add("%s: the data of %s has to stay in %q, this control plane is in %q (region)", key, t.Name, t.Region, c.Region)
		}
		if len(t.Environments) == 0 {
			p.add("%s.environments must name at least one environment", key)
		}
		for j, e := range t.Environments {
			checkName(&p, fmt.Sprintf("%s.environments[%d]", key, j), e)
		}
		if h := t.SCIMTokenSHA256; h != "" {
			if b, err := hex.DecodeString(h); err != nil || len(b) != 32 {
				p.add("%s.scimTokenSHA256 must be 64 hex characters (the SHA-256 of the token, not the token)", key)
			}
		}
	}
	for i, r := range c.Relays {
		if _, _, err := net.SplitHostPort(r); err != nil {
			p.add("relays[%d] must be host:port (got %q)", i, r)
		}
	}
	switch c.Outbox.Sink {
	case "", "log":
	case "webhook":
		if u, err := url.Parse(c.Outbox.Webhook.URL); err != nil || u.Scheme != "https" || u.Host == "" {
			p.add("outbox.webhook.url must be an https URL")
		}
		if len(c.Outbox.WebhookSecret) < 16 {
			p.add("the webhook sink needs STIT_OUTBOX_WEBHOOK_SECRET (at least 16 characters)")
		}
	default:
		p.add("outbox.sink must be \"log\" or \"webhook\"")
	}
	for i, s := range c.Rollout.Stages {
		if s < 1 || s > 100 || i > 0 && s <= c.Rollout.Stages[i-1] {
			p.add("rollout.stages must be increasing percentages")
			break
		}
	}
	if n := len(c.Rollout.Stages); n > 0 && c.Rollout.Stages[n-1] != 100 {
		p.add("rollout.stages must end at 100")
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	if a := c.Approvals; a.Listen != "" || a.Origin != "" {
		checkListen(&p, "approvals.listen", a.Listen)
		if !dev || a.TLS.Cert != "" || a.TLS.Key != "" {
			a.TLS.check(&p, "approvals.tls", false)
		} else if !IsLoopback(a.Listen) {
			p.add("approvals.tls is required unless --dev serves the page on loopback")
		}
		rpID, console := "", []string(nil)
		if w := c.WebAuthn; w != nil {
			rpID, console = w.RPID, w.RPOrigins
		}
		if err := checkApprovalOrigin(a.Origin, rpID, console); err != nil {
			p.add("approvals.origin %v", err)
		}
	}
	return p.err()
}

// KeyAttestation names the makers and models of hardware keys.
type KeyAttestation struct {
	// Roots is a PEM file with the makers' attestation CAs.
	Roots string `yaml:"roots"`
	// Models maps the AAGUID of a model to the name shown for it.
	Models map[string]string `yaml:"models"`
}

// checkApprovalOrigin reports what is wrong with the origin of the approval
// page: it has to be one the passkeys work on and not one of the console's.
func checkApprovalOrigin(origin, rpID string, console []string) error {
	scheme, host, okay := strings.Cut(origin, "://")
	name, _, _ := strings.Cut(host, ":")
	switch {
	case !okay || host == "" || strings.ContainsAny(host, "/?#@") || scheme != "https" && (scheme != "http" || name != "localhost"):
		return errors.New("must be an origin such as https://approve.example.internal")
	case rpID == "":
		return errors.New("needs webauthn.rpID: operations are approved with passkeys")
	case name != rpID && !strings.HasSuffix(name, "."+rpID):
		return fmt.Errorf("must be %s or a name under it, or the passkeys do not work there", rpID)
	case slices.Contains(console, origin):
		return errors.New("must not be an origin of the console, which could then change the page")
	}
	return nil
}

// ---- stit-signer -----------------------------------------------------------

// Signer is the configuration of stit-signer, the independent cosigner of
// policy bundles. It has no secrets besides the key file.
type Signer struct {
	TrustDomain string `yaml:"trustDomain"`
	// Listen is served with mutual TLS; only the control plane's
	// certificate is admitted. TLS.Cert carries
	// spiffe://<trustDomain>/signer/<name>.
	Listen string   `yaml:"listen"`
	TLS    TLSFiles `yaml:"tls"`
	// KeyDir holds cosign.key (mode 0600).
	KeyDir string `yaml:"keyDir"`
	// Vault, when it names "cosign", holds the key instead of KeyDir.
	Vault *Vault `yaml:"vault"`
	// HSM does the same for a PKCS#11 device behind stit-hsm.
	HSM *HSM `yaml:"hsm"`
	// ControlKeys are the release keys of the control plane: key id to
	// public key (base64url). ControlKeysFile is a JSON file with the same
	// map, as written by `stit keys generate`.
	ControlKeys     map[string]string `yaml:"controlKeys"`
	ControlKeysFile string            `yaml:"controlKeysFile"`
	// Approvers maps a reviewer (the subject of their sign-in) to the
	// device keys they may sign approvals with (`stit device pubkey`).
	// ApproversFile is a YAML or JSON file with the same map.
	Approvers     map[string][]string `yaml:"approvers"`
	ApproversFile string              `yaml:"approversFile"`
	// MinApprovals is how many distinct reviewers other than the author
	// must have signed (default 1). Zero is refused unless the binary runs
	// with --dev.
	MinApprovals *int `yaml:"minApprovals"`
	// RequireTests refuses to sign a policy that carries no tests
	// (PolicyTest). The tests a policy does carry always have to pass.
	RequireTests bool `yaml:"requireTests"`
	// MaxValidity bounds the validity window of a bundle (default 1h).
	MaxValidity Duration `yaml:"maxValidity"`
	// StatePath is the file in which the signer remembers what it signed.
	StatePath string `yaml:"statePath"`
	Health    Health `yaml:"health"`
}

// ApplyEnv applies the environment overrides (none).
func (c *Signer) ApplyEnv(env Getenv) {
	if c.Vault != nil {
		c.Vault.Token = env("STIT_VAULT_TOKEN")
	}
}

// Approvals returns the effective minimum number of approvals.
func (c *Signer) Approvals() int {
	if c.MinApprovals == nil {
		return 1
	}
	return *c.MinApprovals
}

// Validate checks the configuration.
func (c *Signer) Validate(dev bool) error {
	var p problems
	checkName(&p, "trustDomain", c.TrustDomain)
	c.Vault.check(&p, "vault")
	c.HSM.check(&p, "hsm", c.Vault)
	checkListen(&p, "listen", c.Listen)
	c.TLS.check(&p, "tls", true)
	if !remote(c.Vault, c.HSM, "cosign") {
		p.require("keyDir", c.KeyDir)
	}
	if len(c.ControlKeys) == 0 && c.ControlKeysFile == "" {
		p.add("controlKeys or controlKeysFile is required")
	}
	switch n := c.Approvals(); {
	case n < 0:
		p.add("minApprovals cannot be negative")
	case n == 0 && !dev:
		p.add("minApprovals: 0 disables the approval check and is only accepted with --dev")
	case n > 0 && len(c.Approvers) == 0 && c.ApproversFile == "":
		p.add("approvers or approversFile is required when minApprovals is above zero")
	}
	if !dev {
		p.require("statePath", c.StatePath)
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// ---- stit-relay ------------------------------------------------------------

// Relay is the configuration of stit-relay: one relay of one zone.
type Relay struct {
	TrustDomain string `yaml:"trustDomain"`
	Zone        string `yaml:"zone"`
	// Tunnel is where connectors dial in (mutual TLS, ALPN stit-tunnel/1).
	Tunnel struct {
		Listen string `yaml:"listen"`
	} `yaml:"tunnel"`
	// Clients is where users connect (TLS, the relay's certificate).
	Clients struct {
		Listen string `yaml:"listen"`
		// AllowKeyless admits clients that do not show the grant's key in
		// the TLS handshake, while old ones are being replaced.
		AllowKeyless bool `yaml:"allowKeyless"`
	} `yaml:"clients"`
	// TLS.Cert carries spiffe://<trustDomain>/relay/<zone>.
	TLS TLSFiles `yaml:"tls"`
	// Trust is the trust file (`stit keys generate`); the relay uses the
	// grant keys in it to refuse garbage before it reaches a connector.
	Trust                string `yaml:"trust"`
	MaxFlows             int    `yaml:"maxFlows"`
	MaxFlowsPerConnector int    `yaml:"maxFlowsPerConnector"`
	// MaxMegabitsPerSecond is what the relay may pass on, both directions
	// together; zero leaves it to the network.
	MaxMegabitsPerSecond int `yaml:"maxMegabitsPerSecond"`
	// Weights is how many shares of maxFlows and maxMegabitsPerSecond an
	// organisation has (default 1).
	Weights       map[string]int `yaml:"weights"`
	HelloInterval Duration       `yaml:"helloInterval"`
	SetupTimeout  Duration       `yaml:"setupTimeout"`
	Health        Health         `yaml:"health"`
}

// ApplyEnv applies the environment overrides (none).
func (c *Relay) ApplyEnv(Getenv) {}

// Validate checks the configuration.
func (c *Relay) Validate() error {
	var p problems
	checkName(&p, "trustDomain", c.TrustDomain)
	checkName(&p, "zone", c.Zone)
	checkListen(&p, "tunnel.listen", c.Tunnel.Listen)
	checkListen(&p, "clients.listen", c.Clients.Listen)
	c.TLS.check(&p, "tls", true)
	p.require("trust", c.Trust)
	if c.MaxFlows < 0 || c.MaxFlowsPerConnector < 0 {
		p.add("maxFlows and maxFlowsPerConnector cannot be negative")
	}
	if c.MaxMegabitsPerSecond < 0 || c.MaxMegabitsPerSecond > 1_000_000 {
		p.add("maxMegabitsPerSecond must be from 0 to 1000000")
	}
	for t, w := range c.Weights {
		checkName(&p, "weights: "+t, t)
		if w < 1 || w > 1000 {
			p.add("weights.%s must be from 1 to 1000", t)
		}
	}
	if len(c.Weights) > 0 && c.MaxFlows == 0 && c.MaxMegabitsPerSecond == 0 {
		p.add("weights divide maxFlows and maxMegabitsPerSecond, and neither is set")
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// ---- enforcement points (gateway, broker) ----------------------------------

// Point is what every Go enforcement point configures: who it is, where the
// control plane is and what it pins.
type Point struct {
	TrustDomain string `yaml:"trustDomain"`
	Tenant      string `yaml:"tenant"`
	Environment string `yaml:"environment"`
	// Name is the instance name; it must equal the name in the certificate.
	Name string `yaml:"name"`
	// Identity is the workload certificate of this instance and the
	// deployment CA.
	Identity TLSFiles `yaml:"identity"`
	Control  struct {
		// URL is the base URL of the control plane's instance API.
		URL string `yaml:"url"`
	} `yaml:"control"`
	// Trust is the trust file.
	Trust string `yaml:"trust"`
	// StateDir keeps the active bundle and the newest revocation notice
	// across restarts.
	StateDir string `yaml:"stateDir"`
	// SyncWaitSeconds is the long-poll duration (default 20; it must stay
	// below a third of the lease lifetime).
	SyncWaitSeconds int `yaml:"syncWaitSeconds"`
	Queue           struct {
		// Capacity bounds the local audit queue (default 10000).
		Capacity int `yaml:"capacity"`
		// Persist keeps the queue in StateDir, encrypted with the key from
		// STIT_QUEUE_KEY (32 bytes, base64).
		Persist bool `yaml:"persist"`
		// Key comes from STIT_QUEUE_KEY only.
		Key string `yaml:"-"`
	} `yaml:"queue"`
	// Tracing exports OpenTelemetry spans of this instance.
	Tracing Tracing `yaml:"tracing"`
}

func (c *Point) applyEnv(env Getenv) { c.Queue.Key = env("STIT_QUEUE_KEY") }

func (c *Point) check(p *problems, needControl bool) {
	c.Tracing.check(p)
	checkName(p, "trustDomain", c.TrustDomain)
	checkName(p, "tenant", c.Tenant)
	checkName(p, "environment", c.Environment)
	checkName(p, "name", c.Name)
	c.Identity.check(p, "identity", true)
	if needControl {
		checkHTTPSURL(p, "control.url", c.Control.URL)
		p.require("trust", c.Trust)
		if c.SyncWaitSeconds < 0 || c.SyncWaitSeconds > 20 {
			p.add("syncWaitSeconds must be between 0 and 20")
		}
		if c.Queue.Persist {
			if c.StateDir == "" {
				p.add("queue.persist needs stateDir")
			}
			if c.Queue.Key == "" {
				p.add("queue.persist needs STIT_QUEUE_KEY (32 random bytes, base64)")
			}
		}
	}
}

// Backend is where the gateway forwards the requests of one workload.
type Backend struct {
	// URL is the base URL of the application. It comes from here, never
	// from a request.
	URL string `yaml:"url"`
	// MTLS makes the gateway present its certificate and require the
	// backend to hold the workload certificate of the same name.
	MTLS bool `yaml:"mtls"`
}

// SecretSource says where a secret referenced by policy comes from: an
// environment variable or a file that only the gateway can read.
type SecretSource struct {
	Env  string `yaml:"env"`
	File string `yaml:"file"`
}

// Gateway is the configuration of stit-gateway.
//
// Environment: STIT_QUEUE_KEY; the variables named under secrets.
type Gateway struct {
	Point `yaml:",inline"`
	// Listen is the public listener. With TLS configured the gateway
	// terminates TLS itself; without it, it expects a TLS terminating load
	// balancer listed in trustedProxies.
	Listen string   `yaml:"listen"`
	TLS    TLSFiles `yaml:"tls"`
	// Scheme is what clients used to reach the gateway (default "https").
	Scheme string `yaml:"scheme"`
	Auth   struct {
		// OIDC verifies end-user tokens. Without it no request is
		// authenticated and only anonymous routes work.
		OIDC *OIDC `yaml:"oidc"`
	} `yaml:"auth"`
	// Backends and Static are keyed by workload name.
	Backends   map[string]Backend `yaml:"backends"`
	Static     map[string]string  `yaml:"static"`
	Quarantine struct {
		Dir       string `yaml:"dir"`
		Published string `yaml:"published"`
	} `yaml:"quarantine"`
	// Secrets resolves the secret references of webhook routes
	// ("secret:payment-webhook").
	Secrets        map[string]SecretSource `yaml:"secrets"`
	TrustedProxies []string                `yaml:"trustedProxies"`
	MaxHeaderBytes int                     `yaml:"maxHeaderBytes"`
	MaxConns       int                     `yaml:"maxConns"`
	BodyTimeout    Duration                `yaml:"bodyTimeout"`
	BackendTimeout Duration                `yaml:"backendTimeout"`
	Health         Health                  `yaml:"health"`
	// ExtAuthz runs the gateway as an Envoy ext_authz HTTP service: it
	// decides and returns headers, Envoy forwards. Backends are not used.
	ExtAuthz bool `yaml:"extAuthz"`
	// Instances is how many gateways serve the same public addresses. Each
	// counts for itself, so each gives out this part of the policy's budgets.
	Instances int `yaml:"instances"`
	// XDS makes stit-extauthz also serve Envoy its configuration, rendered
	// from the verified policy. stit-gateway refuses it.
	XDS *XDS `yaml:"xds"`
	// HTTP3 also serves HTTP/3, in stit-gateway-http3. stit-gateway, which
	// has no QUIC in it, refuses it.
	HTTP3 *HTTP3 `yaml:"http3"`
	// SecurityTxt is served as /.well-known/security.txt (RFC 9116) on every
	// host of the policy.
	SecurityTxt *SecurityTxt `yaml:"securityTxt"`
}

// HTTP3 is the UDP side of the public listener.
type HTTP3 struct {
	Listen string `yaml:"listen"`
	// Port is what clients are told, when they reach another one than the one
	// listened on (a load balancer, a redirect to an unprivileged port).
	Port int `yaml:"port"`
}

// PublicPort is the port clients are told, 0 if there is none.
func (h *HTTP3) PublicPort() int {
	if h.Port != 0 {
		return h.Port
	}
	_, port, _ := net.SplitHostPort(h.Listen)
	n, _ := strconv.Atoi(port)
	return n
}

// SecurityTxt says whom to tell about a weakness. Every address is a URI:
// https://, mailto: or tel:.
type SecurityTxt struct {
	Contact []string `yaml:"contact"`
	// Expires is the day until which somebody vouches that this is right.
	Expires    string   `yaml:"expires"`
	Policy     string   `yaml:"policy"`
	Encryption string   `yaml:"encryption"`
	Languages  []string `yaml:"languages"`
}

func (s *SecurityTxt) check(p *problems) {
	if len(s.Contact) == 0 {
		p.add("securityTxt.contact must name at least one address")
	}
	uri := func(field, v string, schemes ...string) {
		u, err := url.Parse(v)
		if err != nil || !slices.Contains(schemes, u.Scheme) || u.Host == "" && u.Opaque == "" || strings.ContainsAny(v, " \r\n") {
			p.add("securityTxt.%s must be a URI (%s), got %q", field, strings.Join(schemes, ", "), v)
		}
	}
	for _, c := range s.Contact {
		uri("contact", c, "https", "mailto", "tel")
	}
	if s.Policy != "" {
		uri("policy", s.Policy, "https")
	}
	if s.Encryption != "" {
		uri("encryption", s.Encryption, "https", "dns", "openpgp4fpr")
	}
	for _, l := range s.Languages {
		if !languageTag.MatchString(l) {
			p.add("securityTxt.languages: %q is not a language tag", l)
		}
	}
	// A date in the past is not an error: a gateway must not fail to start
	// over it. The file is no longer served then.
	if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
		p.add("securityTxt.expires must be a day, as in 2027-06-30")
	}
}

var languageTag = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// SQLProxy configures stit-sqlproxy.
type SQLProxy struct {
	Point `yaml:",inline"`
	// Databases maps a service of the policy to its listener and database.
	Databases map[string]SQLDatabase `yaml:"databases"`
	Health    Health                 `yaml:"health"`
}

// SQLDatabase is one database behind the proxy. The policy's destination of
// the service is the proxy's listener, not the database.
type SQLDatabase struct {
	Listen string `yaml:"listen"`
	// TLS serves clients that ask for it (sslmode=require).
	TLS TLSFiles `yaml:"tls"`
	// Upstream is the database (host:port). With UpstreamCA the proxy
	// insists on TLS and verifies the certificate for UpstreamName
	// (default: the host).
	Upstream     string `yaml:"upstream"`
	UpstreamCA   string `yaml:"upstreamCA"`
	UpstreamName string `yaml:"upstreamName"`
}

// ApplyEnv applies the environment overrides (none).
func (c *SQLProxy) ApplyEnv(Getenv) {}

// Validate checks the configuration.
func (c *SQLProxy) Validate() error {
	var p problems
	c.check(&p, true)
	if len(c.Databases) == 0 {
		p.add("databases must name at least one service")
	}
	for name, d := range c.Databases {
		key := "databases." + name
		checkListen(&p, key+".listen", d.Listen)
		if _, _, err := net.SplitHostPort(d.Upstream); err != nil {
			p.add("%s.upstream must be host:port", key)
		}
		if (d.TLS.Cert == "") != (d.TLS.Key == "") {
			p.add("%s.tls: cert and key go together", key)
		}
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// XDS configures the Envoy discovery service of stit-extauthz. Certificate
// paths are paths on Envoy's side.
type XDS struct {
	// Node is the node id Envoy must present.
	Node string `yaml:"node"`
	// Listen is the address of Envoy's public listener.
	Listen string `yaml:"listen"`
	// Cluster is the name of the bootstrap cluster that reaches this
	// service (default "stit").
	Cluster string `yaml:"cluster"`
	// TLS is the public certificate of the listener.
	TLS TLSFiles `yaml:"tls"`
	// Upstream verifies https backends (ca) and identifies Envoy to mtls
	// backends (cert, key).
	Upstream TLSFiles `yaml:"upstream"`
}

// ApplyEnv applies the environment overrides.
func (c *Gateway) ApplyEnv(env Getenv) { c.applyEnv(env) }

// Proxies parses TrustedProxies.
func (c *Gateway) Proxies() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range c.TrustedProxies {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("trustedProxies: %q is neither an address nor a prefix", s)
			}
			pf = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, pf)
	}
	return out, nil
}

// Validate checks the configuration.
func (c *Gateway) Validate() error {
	var p problems
	c.check(&p, true)
	checkListen(&p, "listen", c.Listen)
	if c.TLS.Cert != "" || c.TLS.Key != "" {
		c.TLS.check(&p, "tls", false)
	}
	switch c.Scheme {
	case "", "https", "http":
	default:
		p.add("scheme must be https or http")
	}
	if c.Auth.OIDC != nil {
		c.Auth.OIDC.check(&p, "auth.oidc")
	}
	names := make([]string, 0, len(c.Backends))
	for n := range c.Backends {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b := c.Backends[n]
		u, err := url.Parse(b.URL)
		if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			p.add("backends.%s.url must be an http or https URL", n)
			continue
		}
		if b.MTLS && u.Scheme != "https" {
			p.add("backends.%s: mtls needs an https URL", n)
		}
	}
	for ref, s := range c.Secrets {
		if (s.Env == "") == (s.File == "") {
			p.add("secrets.%q needs exactly one of env and file", ref)
		}
	}
	if x := c.XDS; x != nil {
		if x.Cluster == "" {
			x.Cluster = "stit"
		}
		p.require("xds.node", x.Node)
		checkListen(&p, "xds.listen", x.Listen)
		if (x.TLS.Cert == "") != (x.TLS.Key == "") || (x.Upstream.Cert == "") != (x.Upstream.Key == "") {
			p.add("xds: cert and key go together")
		}
		if !IsLoopback(c.Listen) {
			p.add("listen must be on loopback, next to Envoy, when xds is configured")
		}
	}
	if h := c.HTTP3; h != nil {
		checkListen(&p, "http3.listen", h.Listen)
		if h.PublicPort() < 1 || h.PublicPort() > 65535 {
			p.add("http3: clients need a port to be told, in http3.port or http3.listen")
		}
		if !c.TLS.Set() {
			p.add("http3 needs tls: QUIC cannot do without, and a proxy in front does not pass it on")
		}
		if c.ExtAuthz {
			p.add("http3 is served by the gateway itself, not with extAuthz")
		}
	}
	if c.Instances < 0 || c.Instances > 100 {
		p.add("instances must be between 1 and 100")
	}
	if c.SecurityTxt != nil {
		c.SecurityTxt.check(&p)
		if c.ExtAuthz {
			p.add("securityTxt is served by the gateway itself, not with extAuthz: Envoy forwards the request")
		}
	}
	if (c.Quarantine.Dir == "") != (c.Quarantine.Published == "") {
		p.add("quarantine.dir and quarantine.published go together")
	}
	if _, err := c.Proxies(); err != nil {
		p.add("%v", err)
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// Egress is the configuration of stit-egress, the proxy through which
// workloads open connections of their own. It runs with a gateway identity
// (an edge enforcement point) and enforces the EgressPolicy of each
// workload from the bundle it verified.
//
// Two ways to know which workload is asking:
//
//   - workload empty: the listener speaks TLS with this instance's
//     certificate and requires a client certificate; the workload is the
//     name in the client's SPIFFE identity;
//   - workload set: a sidecar for exactly one workload. The listener must be
//     on loopback and plain HTTP; every request on it is that workload's.
//
// Environment: STIT_QUEUE_KEY.
type Egress struct {
	Point    `yaml:",inline"`
	Listen   string `yaml:"listen"`
	Workload string `yaml:"workload"`
	// Resolver is the DNS server (host:port) the proxy asks. Empty uses the
	// system resolver. Point it at the resolver the organisation controls.
	Resolver string `yaml:"resolver"`
	// MaxBodyBytes bounds a forwarded request body (default 1 MiB).
	MaxBodyBytes int64 `yaml:"maxBodyBytes"`
	// Timeout bounds a forwarded exchange (default 30s); IdleTimeout ends a
	// tunnel that carries nothing (default 5m).
	Timeout     Duration `yaml:"timeout"`
	IdleTimeout Duration `yaml:"idleTimeout"`
	Health      Health   `yaml:"health"`
}

// ApplyEnv applies the environment overrides.
func (c *Egress) ApplyEnv(env Getenv) { c.applyEnv(env) }

// Validate checks the configuration.
func (c *Egress) Validate() error {
	var p problems
	c.check(&p, true)
	checkListen(&p, "listen", c.Listen)
	if c.Workload != "" {
		checkName(&p, "workload", c.Workload)
		if c.Listen != "" && !IsLoopback(c.Listen) {
			p.add("listen: a sidecar for one workload (workload set) must listen on loopback")
		}
	}
	if c.Resolver != "" {
		if _, _, err := net.SplitHostPort(c.Resolver); err != nil {
			p.add("resolver must be host:port (got %q)", c.Resolver)
		}
	}
	if c.MaxBodyBytes < 0 || c.Timeout < 0 || c.IdleTimeout < 0 {
		p.add("maxBodyBytes, timeout and idleTimeout must not be negative")
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// PodSigner is the configuration of stit-podsigner, which gives the pods of
// a Kubernetes cluster the certificates of their workloads. It runs with a
// gateway identity and follows the signed policy and the revocations.
//
// Environment: STIT_QUEUE_KEY.
type PodSigner struct {
	Point `yaml:",inline"`
	// WorkloadCA is made by `stit ca init --workloads TENANT/ENV`. A CA that
	// could issue other identities is refused.
	WorkloadCA struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"workloadCA"`
	// Namespaces are the ones whose service accounts are named after the
	// workloads (`stit policy kubernetes`).
	Namespaces []string `yaml:"namespaces"`
	// Lifetime of a certificate (default 2h, at least 1h). A pod can ask
	// for less.
	Lifetime Duration `yaml:"lifetime"`
	// Kubernetes is empty in a pod: the service account is used.
	Kubernetes struct {
		URL       string `yaml:"url"`
		CA        string `yaml:"ca"`
		TokenFile string `yaml:"tokenFile"`
	} `yaml:"kubernetes"`
	Health Health `yaml:"health"`
}

// ApplyEnv applies the environment overrides.
func (c *PodSigner) ApplyEnv(env Getenv) { c.applyEnv(env) }

// Validate checks the configuration.
func (c *PodSigner) Validate() error {
	var p problems
	c.check(&p, true)
	p.require("workloadCA.cert", c.WorkloadCA.Cert)
	p.require("workloadCA.key", c.WorkloadCA.Key)
	if len(c.Namespaces) == 0 {
		p.add("namespaces is required")
	}
	for i, n := range c.Namespaces {
		checkName(&p, fmt.Sprintf("namespaces[%d]", i), n)
	}
	if d := c.Lifetime.D(); d != 0 && (d < time.Hour || d > 7*24*time.Hour) {
		p.add("lifetime must be between 1h and 168h")
	}
	if k := c.Kubernetes; k.URL != "" || k.CA != "" || k.TokenFile != "" {
		checkHTTPSURL(&p, "kubernetes.url", k.URL)
		p.require("kubernetes.ca", k.CA)
		p.require("kubernetes.tokenFile", k.TokenFile)
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// Broker domains.
const (
	DomainOrders    = "orders"
	DomainLicensing = "licensing"
	DomainLedger    = "ledger"
)

// Broker is the configuration of stit-broker. One process serves one
// domain of the Workshop example:
//
//   - orders: the operations on orders (audience "orders-broker");
//   - licensing: licence issuing through the isolated licence signer
//     (audience "license-broker", critical);
//   - ledger: the payment ledger of the licensing domain, which receives the
//     payment provider's notifications. It holds the payment key so that the
//     licence broker does not.
//
// Environment: STIT_BROKER_DATABASE_URL overrides store.url; STIT_QUEUE_KEY;
// STIT_PROVIDER_SECRET is the payment provider's webhook secret (ledger).
type Broker struct {
	Point  `yaml:",inline"`
	Domain string `yaml:"domain"`
	// Audience overrides the grant audience of the domain.
	Audience string `yaml:"audience"`
	// Critical brokers do nothing without a current lease. Default: true
	// for licensing, false for orders.
	Critical *bool `yaml:"critical"`
	// Listen is served with mutual TLS (orders, licensing): the caller is
	// a workload identified by its certificate. The ledger serves TLS
	// without client certificates; the provider is authenticated by its
	// signature.
	Listen string `yaml:"listen"`
	// Store is the broker's own database, not the control plane's.
	Store     Store    `yaml:"store"`
	CacheTTL  Duration `yaml:"cacheTTL"`
	Licensing struct {
		Signer struct {
			// URL is the base URL of stit-license-signer; Name the name
			// in its certificate.
			URL  string `yaml:"url"`
			Name string `yaml:"name"`
		} `yaml:"signer"`
		// ReconcileInterval is how often reserved issuances are finished
		// (default 30s).
		ReconcileInterval Duration `yaml:"reconcileInterval"`
	} `yaml:"licensing"`
	// Mail turns on the operation mail.send (orders). Exports are always
	// there; a rule decides who may make one.
	Mail    *Mail `yaml:"mail"`
	Exports struct {
		// TTL is how long an export can be fetched (default 15m, at most
		// 24h).
		TTL Duration `yaml:"ttl"`
	} `yaml:"exports"`
	Ledger struct {
		// KeyDir holds payment.key (mode 0600).
		KeyDir string `yaml:"keyDir"`
		// ProviderSecret comes from STIT_PROVIDER_SECRET only.
		ProviderSecret string `yaml:"-"`
	} `yaml:"ledger"`
	Health Health `yaml:"health"`
}

// Mail is the mail server and the messages the broker may send.
type Mail struct {
	// SMTP is host:port of the server; it must offer STARTTLS.
	SMTP string `yaml:"smtp"`
	// ServerName is the name in its certificate (default: the host).
	ServerName string `yaml:"serverName"`
	Username   string `yaml:"username"`
	// Password comes from STIT_SMTP_PASSWORD only.
	Password string `yaml:"-"`
	// CA is a PEM file with the server's authorities (default: the system's).
	CA   string `yaml:"ca"`
	From string `yaml:"from"`
	// Plaintext permits a relay without STARTTLS on a loopback address.
	Plaintext bool `yaml:"plaintext"`
	// Templates are the messages by name.
	Templates map[string]MailTemplate `yaml:"templates"`
}

// MailTemplate is one message; {{field}} stands for a field of the order.
type MailTemplate struct {
	Subject string `yaml:"subject"`
	Text    string `yaml:"text"`
}

func (m *Mail) check(p *problems) {
	host, _, err := net.SplitHostPort(m.SMTP)
	if err != nil {
		p.add("mail.smtp must be host:port")
	}
	if ip := net.ParseIP(host); m.Plaintext && (ip == nil || !ip.IsLoopback()) {
		p.add("mail.plaintext is only for a loopback address")
	}
	if a, err := mail.ParseAddress(m.From); err != nil || a.Address != m.From {
		p.add("mail.from must be one plain address")
	}
	if len(m.Templates) == 0 {
		p.add("mail.templates is empty")
	}
	if m.Username != "" && m.Password == "" {
		p.add("mail.username needs STIT_SMTP_PASSWORD")
	}
}

// ApplyEnv applies the environment overrides.
func (c *Broker) ApplyEnv(env Getenv) {
	c.applyEnv(env)
	if c.Mail != nil {
		c.Mail.Password = env("STIT_SMTP_PASSWORD")
	}
	if v := env("STIT_BROKER_DATABASE_URL"); v != "" {
		c.Store.URL = v
	}
	c.Ledger.ProviderSecret = env("STIT_PROVIDER_SECRET")
}

// GrantAudience returns the audience of the domain.
func (c *Broker) GrantAudience() string {
	if c.Audience != "" {
		return c.Audience
	}
	if c.Domain == DomainLicensing {
		return "license-broker"
	}
	return "orders-broker"
}

// IsCritical returns the effective criticality.
func (c *Broker) IsCritical() bool {
	if c.Critical != nil {
		return *c.Critical
	}
	return c.Domain == DomainLicensing
}

// Validate checks the configuration.
func (c *Broker) Validate() error {
	var p problems
	checkListen(&p, "listen", c.Listen)
	c.Store.check(&p, "store", "STIT_BROKER_DATABASE_URL")
	switch c.Domain {
	case DomainOrders:
		c.check(&p, true)
	case DomainLicensing:
		c.check(&p, true)
		checkHTTPSURL(&p, "licensing.signer.url", c.Licensing.Signer.URL)
	case DomainLedger:
		c.check(&p, false)
		p.require("ledger.keyDir", c.Ledger.KeyDir)
		if len(c.Ledger.ProviderSecret) < 16 {
			p.add("the ledger needs STIT_PROVIDER_SECRET (at least 16 characters)")
		}
	default:
		p.add("domain must be orders, licensing or ledger")
	}
	if c.Mail != nil {
		if c.Domain != DomainOrders {
			p.add("mail belongs to the orders domain")
		}
		c.Mail.check(&p)
	}
	if t := c.Exports.TTL.D(); t < 0 || t > 24*time.Hour {
		p.add("exports.ttl must be at most 24h")
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}

// ---- stit-license-signer ---------------------------------------------------

// LicenseSigner is the configuration of stit-license-signer, the isolated
// holder of the licence key.
//
// Environment: STIT_LICENSE_DATABASE_URL overrides journal.url.
type LicenseSigner struct {
	TrustDomain string `yaml:"trustDomain"`
	// Listen is served with mutual TLS. TLS.Cert carries
	// spiffe://<trustDomain>/signer/<name>.
	Listen string   `yaml:"listen"`
	TLS    TLSFiles `yaml:"tls"`
	// KeyDir holds entitle.key (mode 0600).
	KeyDir string `yaml:"keyDir"`
	// Vault, when it names "entitle", holds the key instead of KeyDir.
	Vault *Vault `yaml:"vault"`
	// HSM does the same for a PKCS#11 device behind stit-hsm.
	HSM *HSM `yaml:"hsm"`
	// LedgerKeys are the pinned keys of the payment ledger: key id to
	// public key (base64url). LedgerKeysFile is a JSON file with that map.
	LedgerKeys     map[string]string `yaml:"ledgerKeys"`
	LedgerKeysFile string            `yaml:"ledgerKeysFile"`
	// Catalog maps a product to the rights its purchase includes.
	Catalog map[string][]string `yaml:"catalog"`
	// Journal is the signer's own record of what it issued.
	Journal Store `yaml:"journal"`
	// Allow lists the SPIFFE ids of the licence brokers that may call.
	Allow  []string `yaml:"allow"`
	Health Health   `yaml:"health"`
}

// ApplyEnv applies the environment overrides.
func (c *LicenseSigner) ApplyEnv(env Getenv) {
	if v := env("STIT_LICENSE_DATABASE_URL"); v != "" {
		c.Journal.URL = v
	}
	if c.Vault != nil {
		c.Vault.Token = env("STIT_VAULT_TOKEN")
	}
}

// Validate checks the configuration.
func (c *LicenseSigner) Validate() error {
	var p problems
	checkName(&p, "trustDomain", c.TrustDomain)
	c.Vault.check(&p, "vault")
	c.HSM.check(&p, "hsm", c.Vault)
	checkListen(&p, "listen", c.Listen)
	c.TLS.check(&p, "tls", true)
	if !remote(c.Vault, c.HSM, "entitle") {
		p.require("keyDir", c.KeyDir)
	}
	if len(c.LedgerKeys) == 0 && c.LedgerKeysFile == "" {
		p.add("ledgerKeys or ledgerKeysFile is required")
	}
	if len(c.Catalog) == 0 {
		p.add("catalog must name at least one product")
	}
	c.Journal.check(&p, "journal", "STIT_LICENSE_DATABASE_URL")
	if len(c.Allow) == 0 {
		p.add("allow must list the licence brokers that may call")
	}
	for i, a := range c.Allow {
		if !strings.HasPrefix(a, "spiffe://"+c.TrustDomain+"/") {
			p.add("allow[%d] must be a SPIFFE id of trust domain %s", i, c.TrustDomain)
		}
	}
	if c.Health.Listen != "" {
		checkListen(&p, "health.listen", c.Health.Listen)
	}
	return p.err()
}
