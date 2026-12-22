package run

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/devidp"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/signer"
	"github.com/brstic/stit/internal/store"
)

// DevClientID is the OIDC client id of the CLI at the development identity
// provider.
const DevClientID = "stit-cli"

// DevIdPPath is where --dev mounts the development identity provider on the
// user API listener.
const DevIdPPath = "/idp"

// ControlOptions are the command line switches of stit-control.
type ControlOptions struct {
	// Dev replaces the organisation's identity provider with the
	// development one. It is refused unless the user API is on loopback.
	Dev bool
}

// LoadControlKeys reads the five signing keys of the control plane.
func LoadControlKeys(dir string, v *config.Vault, h *config.HSM) (control.Keys, error) {
	var k control.Keys
	for _, e := range []struct {
		purpose string
		into    **keys.Key
	}{{keys.Grant, &k.Grant}, {keys.Lease, &k.Lease}, {keys.Revocation, &k.Revocation}, {keys.Bundle, &k.Bundle}, {keys.Audit, &k.Audit}} {
		key, err := loadKey(v, h, dir, e.purpose)
		if err != nil {
			return k, fmt.Errorf("key %q: %w (create the key set with `stit keys generate`, or name it under keys.vault or keys.hsm)", e.purpose, err)
		}
		*e.into = key
	}
	return k, nil
}

// MigrateControl applies the database migrations and returns.
func MigrateControl(ctx context.Context, cfg *config.Control, log *slog.Logger) error {
	return MigrateStore(ctx, cfg.Store, log)
}

// scopes remembers which organisations and environments have work for the
// background loops: the configured ones and every one an instance reported
// from.
type scopes struct {
	mu sync.Mutex
	m  map[[2]string]bool
}

func (s *scopes) add(tenant, env string) {
	if tenant == "" || env == "" {
		return
	}
	s.mu.Lock()
	if s.m == nil {
		s.m = map[[2]string]bool{}
	}
	s.m[[2]string{tenant, env}] = true
	s.mu.Unlock()
}

func (s *scopes) environments() [][2]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][2]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0]+"/"+out[i][1] < out[j][0]+"/"+out[j][1] })
	return out
}

func (s *scopes) tenants() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range s.environments() {
		if !seen[e[0]] {
			seen[e[0]] = true
			out = append(out, e[0])
		}
	}
	return out
}

// inProcess answers HTTP requests for one URL prefix from a handler, so that
// the development identity provider's discovery document and key set are
// read without a network round trip to our own listener.
type inProcess struct {
	prefix  string
	handler http.Handler
}

type memResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (m *memResponse) Header() http.Header         { return m.header }
func (m *memResponse) WriteHeader(s int)           { m.status = s }
func (m *memResponse) Write(b []byte) (int, error) { return m.body.Write(b) }

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	full := r.URL.Scheme + "://" + r.URL.Host + r.URL.Path
	if !strings.HasPrefix(full, t.prefix+"/") {
		return nil, fmt.Errorf("development identity provider: unexpected request to %s", r.URL.Host)
	}
	req := r.Clone(r.Context())
	req.URL.Path = strings.TrimPrefix(full, t.prefix)
	req.RequestURI = req.URL.RequestURI()
	rec := &memResponse{header: http.Header{}, status: http.StatusOK}
	t.handler.ServeHTTP(rec, req)
	return &http.Response{StatusCode: rec.status, Status: http.StatusText(rec.status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: rec.header, Body: io.NopCloser(bytes.NewReader(rec.body.Bytes())), ContentLength: int64(rec.body.Len()), Request: r}, nil
}

// devAuth builds the development identity provider and the verifier of its
// tokens.
func devAuth(ctx context.Context, cfg *config.Control, issuer string) (*devidp.Provider, authn.Authenticator, error) {
	users := DevUsers()
	if len(cfg.Dev.Users) > 0 {
		users = nil
		for _, u := range cfg.Dev.Users {
			if u.Subject == "" || u.Tenant == "" {
				return nil, nil, errors.New("dev.users: subject and tenant are required")
			}
			users = append(users, devidp.User{Subject: u.Subject, Name: u.Name, Tenant: u.Tenant, Groups: u.Groups, Roles: u.Roles, StitRoles: u.StitRoles, AMR: u.AMR, Risk: u.Risk})
		}
	}
	idp, err := devidp.New(issuer, users)
	if err != nil {
		return nil, nil, err
	}
	idp.TokenTTL = cfg.Dev.TokenTTL.Or(time.Hour)
	clientID := cfg.Dev.ClientID
	if clientID == "" {
		clientID = DevClientID
	}
	client := &http.Client{Transport: inProcess{prefix: issuer, handler: idp.Handler()}}
	v, err := authn.NewOIDC(ctx, issuer, clientID, client, nil)
	if err != nil {
		return nil, nil, err
	}
	return idp, v, nil
}

// oidcAuth discovers the organisation's identity provider. When it does not
// answer, the process starts all the same and goes on trying until ctx ends:
// a control plane that waited for it would leave the enforcement points
// without revocations and leases for as long as the provider is down.
func oidcAuth(ctx context.Context, c config.OIDC, log *slog.Logger) (*authn.Eventual, error) {
	var client *http.Client
	if c.CA != "" {
		pool, err := LoadPool(c.CA)
		if err != nil {
			return nil, err
		}
		client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	e := &authn.Eventual{}
	try := func(wait time.Duration) bool {
		dctx, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		v, err := authn.NewOIDC(dctx, c.Issuer, c.Audience, client, nil)
		if err != nil {
			log.Warn("the identity provider does not answer; nobody can sign in until it does", "issuer", c.Issuer, "error", err.Error())
			return false
		}
		v.DefaultRisk = c.DefaultRisk
		e.Set(v)
		return true
	}
	if try(5 * time.Second) {
		return e, nil
	}
	go func() {
		for pause := 2 * time.Second; ; pause = min(2*pause, 30*time.Second) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			if try(15 * time.Second) {
				log.Info("the identity provider answers", "issuer", c.Issuer)
				return
			}
		}
	}()
	return e, nil
}

// Control runs the control plane until ctx ends.
func Control(ctx context.Context, cfg *config.Control, opt ControlOptions, log *slog.Logger) error {
	if err := cfg.Validate(opt.Dev); err != nil {
		return err
	}
	k, err := LoadControlKeys(cfg.Keys.Dir, cfg.Keys.Vault, cfg.Keys.HSM)
	if err != nil {
		return err
	}
	if k.FormerAudit, err = keys.Publics(cfg.Audit.FormerKeys); err != nil {
		return err
	}
	pool, err := LoadPool(cfg.Instance.TLS.CA)
	if err != nil {
		return err
	}
	leaf, err := LoadKeypair(cfg.Instance.TLS)
	if err != nil {
		return err
	}
	leaf.Log = log
	if err := leaf.Expect(identity.Control(cfg.TrustDomain)); err != nil {
		return err
	}

	st, err := OpenStore(ctx, cfg.Store, log)
	if err != nil {
		return err
	}
	if pg, ok := st.(*store.Postgres); ok {
		if n := pg.KeepForUrgent(); n > 0 {
			log.Info("database connections are kept for revocation", "connections", n)
		} else {
			log.Warn("the database pool has one connection: nothing is kept for revocation")
		}
	}
	g := NewGroup(ctx, log)
	g.OnStop(func() { st.Close() })

	// The user API listens first: in development mode its address is the
	// issuer of the tokens.
	apiLn, err := Listen(cfg.API.Listen)
	if err != nil {
		return err
	}
	apiTLS := cfg.API.TLS.Set()
	var apiCert *Keypair
	if apiTLS {
		if apiCert, err = LoadKeypair(cfg.API.TLS); err != nil {
			return err
		}
		apiCert.Log = log
	}

	var (
		auth authn.Authenticator
		idp  *devidp.Provider
	)
	if opt.Dev {
		if !config.IsLoopback(apiLn.Addr().String()) {
			return errors.New("--dev: the user API must listen on a loopback address")
		}
		scheme := "http"
		if apiTLS {
			scheme = "https"
		}
		issuer := scheme + "://" + apiLn.Addr().String() + DevIdPPath
		if idp, auth, err = devAuth(ctx, cfg, issuer); err != nil {
			return fmt.Errorf("development identity provider: %w", err)
		}
		log.Warn("INSECURE DEVELOPMENT MODE: sign-in is a pick from a list, without passwords. Never expose this listener.", "issuer", issuer)
	} else {
		v, err := oidcAuth(ctx, cfg.Auth.OIDC, log)
		if err != nil {
			return err
		}
		auth = v
	}

	cosigner := &signer.Client{URL: strings.TrimSuffix(cfg.Signer.URL, "/"), HTTP: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: ClientTLS(leaf, pool, cfg.TrustDomain, identity.RoleSigner, cfg.Signer.Name), ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second},
	}}

	var webAuthn *control.WebAuthnConfig
	if w := cfg.WebAuthn; w != nil && w.RPID != "" {
		webAuthn = &control.WebAuthnConfig{RPID: w.RPID, RPDisplayName: w.RPDisplayName, RPOrigins: w.RPOrigins, HardwareKeys: w.HardwareKeys, Required: w.Required}
		if a := w.Attestation; a != nil {
			roots, err := os.ReadFile(a.Roots)
			if err != nil {
				return err
			}
			if webAuthn.Attestation, err = control.NewKeyAttestation(roots, a.Models); err != nil {
				return fmt.Errorf("webauthn.attestation: %w", err)
			}
		}
	}
	scimTokens, tenantEnvs, orgs := map[string]string{}, map[string][]string{}, map[string]control.Organisation{}
	for _, t := range cfg.Tenants {
		tenantEnvs[t.Name] = t.Environments
		orgs[t.Name] = control.Organisation{Name: t.Name, Owner: t.Owner, Region: cfg.Region, RetentionDays: cfg.Retention(t.Name), Environments: t.Environments}
		if t.SCIMTokenSHA256 != "" {
			scimTokens[strings.ToLower(t.SCIMTokenSHA256)] = t.Name
			log.Info("SCIM provisioning is on", "tenant", t.Name, "path", "/scim/v2/")
		}
	}
	srv := control.New(control.Config{
		TrustDomain: cfg.TrustDomain, Issuer: cfg.Issuer,
		BundleTTL: cfg.BundleTTL.D(), LeaseTTL: cfg.LeaseTTL.D(),
		Stages: cfg.Rollout.Stages, Soak: cfg.Rollout.Soak.D(), SilenceHalt: cfg.Rollout.SilenceHalt.D(),
		MinAgentVersion: cfg.MinAgentVersion, PrivilegedFreshness: cfg.PrivilegedFreshness.D(), MaxDelegationDepth: cfg.MaxDelegationDepth,
		AuditExport: cfg.Audit.Export.Format != "", Relays: cfg.Relays, SCIMTokens: scimTokens, TenantEnvironments: tenantEnvs, Organisations: orgs, WebAuthn: webAuthn, ApprovalOrigin: cfg.Approvals.Origin,
	}, st, auth, k, cosigner)
	srv.Log = log
	if x := cfg.Audit.AnchorS3; x != nil {
		var ca []byte
		if x.CA != "" {
			if ca, err = os.ReadFile(x.CA); err != nil {
				return err
			}
		}
		client, err := audit.S3Client(ca)
		if err != nil {
			return err
		}
		srv.Anchor = &audit.S3Anchor{URL: x.URL, Region: x.Region, Prefix: x.Prefix, AccessKey: x.AccessKey, SecretKey: x.SecretKey,
			Lock: time.Duration(x.LockDays) * 24 * time.Hour, Client: client}
	} else if cfg.Audit.AnchorDir != "" {
		srv.Anchor = &audit.FileAnchor{Dir: cfg.Audit.AnchorDir}
	} else {
		log.Warn("neither audit.anchorDir nor audit.anchorS3 is set: the audit chain is not checkpointed outside the database")
	}
	if len(cfg.Relays) == 0 {
		log.Warn("relays is empty: sessions are granted without telling the client where to connect")
	}

	known := &scopes{}
	for _, t := range cfg.Tenants {
		for _, e := range t.Environments {
			known.add(t.Name, e)
		}
	}

	// User API.
	api := http.NewServeMux()
	api.Handle("/", srv.Handler())
	if idp != nil {
		api.Handle(DevIdPPath+"/", http.StripPrefix(DevIdPPath, idp.Handler()))
	}
	tracer := newTracer("stit-control", cfg.Tracing, false)
	defer tracer.Close()
	apiSrv := &http.Server{Handler: AccessLog(log.With("api", "user"), "", tracer.Middleware(api)), ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	if apiTLS {
		apiSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return apiCert.Get(), nil }}
	} else {
		log.Warn("the user API is served without TLS (accepted with --dev on loopback only)")
	}
	g.Serve("user-api", apiSrv, apiLn)

	// The approval page: nothing else is served on its origin.
	if a := cfg.Approvals; a.Listen != "" {
		page := &http.Server{Handler: AccessLog(log.With("api", "approvals"), "", srv.SurfaceHandler()), ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
		if a.TLS.Set() {
			cert, err := LoadKeypair(a.TLS)
			if err != nil {
				apiLn.Close()
				return err
			}
			cert.Log = log
			page.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.Get(), nil }}
		}
		ln, err := Listen(a.Listen)
		if err != nil {
			apiLn.Close()
			return err
		}
		g.Serve("approval-page", page, ln)
	}

	// Instance API: mutual TLS, identity from the certificate.
	instLn, err := Listen(cfg.Instance.Listen)
	if err != nil {
		apiLn.Close()
		return err
	}
	inst := srv.InstanceHandler()
	observed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			if id, err := identity.PeerID(*r.TLS, cfg.TrustDomain); err == nil {
				known.add(id.Tenant, id.Environment)
			}
		}
		inst.ServeHTTP(w, r)
	})
	g.Serve("instance-api", &http.Server{
		Handler:   AccessLog(log.With("api", "instance"), cfg.TrustDomain, tracer.Middleware(observed)),
		TLSConfig: ServerTLS(leaf, pool, true, "h2", "http/1.1"),
	}, instLn)

	// Background work.
	g.Go("rollout tick", func(ctx context.Context) error {
		return Every(ctx, cfg.Rollout.TickInterval.Or(5*time.Second), log, "rollout tick", func(ctx context.Context) error {
			for _, e := range known.environments() {
				srv.Tick(ctx, e[0], e[1])
			}
			return nil
		})
	})
	g.Go("signals of other replicas", func(ctx context.Context) error {
		srv.ListenToReplicas(ctx)
		<-ctx.Done()
		return nil
	})
	if srv.Anchor != nil {
		g.Go("audit checkpoints", func(ctx context.Context) error {
			return Every(ctx, cfg.Audit.CheckpointInterval.Or(5*time.Minute), log, "audit checkpoint", func(ctx context.Context) error {
				var first error
				for _, t := range known.tenants() {
					if _, err := srv.Checkpoint(ctx, t); err != nil && first == nil {
						first = fmt.Errorf("tenant %s: %w", t, err)
						continue
					}
					if days := cfg.Retention(t); days > 0 {
						if n, err := srv.PruneAudit(ctx, t, time.Duration(days)*24*time.Hour); err != nil && first == nil {
							first = fmt.Errorf("tenant %s: retention: %w", t, err)
						} else if n > 0 {
							log.Info("audit events deleted under retention", "tenant", t, "deleted", n, "days", days)
						}
					}
				}
				return first
			})
		})
	}
	if x := cfg.Audit.Export; x.Format != "" {
		sink, err := auditSink(x, log)
		if err != nil {
			return fmt.Errorf("audit.export: %w", err)
		}
		exp := &audit.Exporter{Store: st, Sink: sink, Clock: time.Now}
		g.Go("audit export", func(ctx context.Context) error {
			return Every(ctx, x.Interval.Or(5*time.Second), log, "audit export", func(ctx context.Context) error {
				var first error
				for _, t := range known.tenants() {
					if _, err := exp.Run(ctx, t); err != nil && first == nil {
						first = fmt.Errorf("tenant %s: %w", t, err)
					}
				}
				return first
			})
		})
	}
	ob := &outbox{store: st, log: log, sink: cfg.Outbox.Sink, url: cfg.Outbox.Webhook.URL, secret: []byte(cfg.Outbox.WebhookSecret),
		client: &http.Client{Timeout: 10 * time.Second}}
	g.Go("outbox", func(ctx context.Context) error {
		return Every(ctx, cfg.Outbox.Interval.Or(5*time.Second), log, "outbox delivery", ob.deliver)
	})
	SweepLoop(g, st)

	if err := g.ServeHealth(cfg.Health, &Health{Ready: func(ctx context.Context) (bool, map[string]any) {
		_, err := st.Outbox(ctx, 1)
		return err == nil, map[string]any{"store": err == nil}
	}, Stats: withTraceStats(tracer, srv.Stats)}); err != nil {
		return err
	}
	log.Info("stit-control is ready", "trustDomain", cfg.TrustDomain, "store", cfg.Store.Driver, "dev", opt.Dev, "version", Version)
	return g.Wait()
}

// auditSink builds the way to the SIEM.
func auditSink(x config.AuditExport, log *slog.Logger) (audit.Sink, error) {
	t := &tls.Config{MinVersion: tls.VersionTLS12}
	if x.TLS.CA != "" {
		pool, err := LoadPool(x.TLS.CA)
		if err != nil {
			return nil, err
		}
		t.RootCAs = pool
	}
	if x.TLS.Set() {
		k, err := LoadKeypair(x.TLS)
		if err != nil {
			return nil, err
		}
		k.Log = log
		t.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return k.Get(), nil }
	}
	if x.Format == "syslog" {
		host, _ := os.Hostname()
		return &audit.SyslogSink{Address: x.Address, TLS: t, Host: host, MaxMessage: x.MaxMessage}, nil
	}
	return &audit.HTTPSink{URL: x.URL, Authorization: x.Authorization, HEC: x.Format == "splunk-hec",
		Client: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: t, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}}}, nil
}

// outbox delivers messages the control plane wrote together with the change
// they announce (for example the notification that emergency access was
// opened) to a channel the caller of the API does not control. Delivery is
// at least once: a message is marked done only after the sink accepted it.
type outbox struct {
	store  store.Store
	log    *slog.Logger
	sink   string
	url    string
	secret []byte
	client *http.Client
}

// OutboxSignature signs a delivery: "t=<unix>,v1=<hex HMAC-SHA256(secret, t.body)>".
func OutboxSignature(secret, body []byte, at time.Time) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

func (o *outbox) deliver(ctx context.Context) error {
	for {
		items, err := o.store.Outbox(ctx, 100)
		if err != nil || len(items) == 0 {
			return err
		}
		var done []int64
		var failed error
		for _, it := range items {
			if err := o.send(ctx, it); err != nil {
				failed = err
				break
			}
			done = append(done, it.ID)
		}
		if len(done) > 0 {
			if err := o.store.OutboxDone(ctx, done); err != nil {
				return err
			}
		}
		if failed != nil || len(items) < 100 {
			return failed
		}
	}
}

func (o *outbox) send(ctx context.Context, it store.OutboxItem) error {
	if o.sink != "webhook" {
		o.log.Info("outbox message", "id", it.ID, "tenant", it.Tenant, "topic", it.Topic, "payload", json.RawMessage(it.Payload))
		return nil
	}
	body, err := json.Marshal(map[string]any{"id": it.ID, "tenant": it.Tenant, "topic": it.Topic, "payload": json.RawMessage(it.Payload)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Stit-Delivery-Id", strconv.FormatInt(it.ID, 10))
	req.Header.Set("Stit-Signature", OutboxSignature(o.secret, body, time.Now()))
	resp, err := o.client.Do(req)
	if err != nil {
		return errors.New("the outbox webhook is unreachable")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the outbox webhook answered %d", resp.StatusCode)
	}
	return nil
}
