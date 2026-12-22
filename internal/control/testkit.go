package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/signer"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/timing"
)

// Harness is a complete control plane wired in memory: store, signer, test
// identities and a clock that only moves when told to. The acceptance tests
// and the lab use it; nothing in it weakens a check.
type Harness struct {
	Server   *Server
	Signer   *signer.Signer
	Store    store.Store
	Anchor   *audit.MemoryAnchor
	Trust    *keys.Trust
	Tokens   authn.Static
	Devices  map[string]ed25519.PrivateKey
	API      http.Handler
	Instance http.Handler

	// Real makes the harness follow the wall clock instead of its own.
	Real bool

	mu  sync.Mutex
	now time.Time
}

// PeerHeader carries the SPIFFE id of the caller in harness requests, where
// there is no TLS connection to take it from. Only the harness installs a
// Peer function that reads it.
const PeerHeader = "X-Test-Peer"

// Users of the harness. The token of each user is "token-<name>".
var harnessUsers = []struct {
	name   string
	groups []string
	roles  []string
	stit   []string
	amr    []string
}{
	{"olga", []string{"dev"}, nil, []string{authn.RoleServiceOwner}, []string{"hwk"}},
	{"vera", []string{"security"}, nil, []string{authn.RoleSecurityReviewer}, []string{"hwk"}},
	{"oto", []string{"ops"}, nil, []string{authn.RoleOperator}, []string{"hwk"}},
	{"ana", []string{"audit"}, nil, []string{authn.RoleAuditor}, []string{"hwk"}},
	{"hana", []string{"ops"}, nil, []string{authn.RoleBreakGlass}, []string{"hwk"}},
	{"mila", []string{"dba"}, nil, nil, []string{"hwk"}},
	{"luka", []string{"licensing"}, nil, nil, []string{"hwk"}},
	{"kosta", []string{"contractors", "dba"}, nil, nil, []string{"pwd"}},
	{"c-77", nil, []string{"customer"}, nil, []string{"pwd"}},
	{"c-88", nil, []string{"customer"}, nil, []string{"pwd"}},
	{"ana-analyst", nil, []string{"analyst"}, nil, []string{"pwd"}},
	{"sava", nil, []string{"support"}, nil, []string{"hwk"}},
	{"lena", nil, []string{"support-lead"}, nil, []string{"hwk"}},
	{"s-2", nil, []string{"support"}, nil, []string{"hwk"}},
	{"dual", []string{"dev"}, nil, []string{authn.RoleServiceOwner, authn.RoleSecurityReviewer, authn.RoleOperator}, []string{"hwk"}},
	{"pera", []string{"dev"}, nil, []string{authn.RoleOperator}, []string{"pwd"}},
}

// NewHarness builds a harness on the given store (memory when nil).
func NewHarness(st store.Store, start time.Time) *Harness {
	return NewInstallation(st, start, 11)
}

// NewInstallation is a harness whose platform keys are made from seed (six in
// a row), so that two of them are as separate as two real installations. The
// people and their devices are the same.
func NewInstallation(st store.Store, start time.Time, seed byte) *Harness {
	if st == nil {
		st = store.NewMemory()
	}
	h := &Harness{Store: st, now: start, Tokens: authn.Static{}, Devices: map[string]ed25519.PrivateKey{}, Anchor: &audit.MemoryAnchor{}}
	k := Keys{Grant: keys.FromSeed(keys.Grant, seed), Lease: keys.FromSeed(keys.Lease, seed+1), Revocation: keys.FromSeed(keys.Revocation, seed+2),
		Bundle: keys.FromSeed(keys.Bundle, seed+3), Audit: keys.FromSeed(keys.Audit, seed+4)}
	cosign := keys.FromSeed(keys.Cosign, seed+5)
	h.Signer = &signer.Signer{Key: cosign, Control: map[string]ed25519.PublicKey{k.Bundle.ID: k.Bundle.Public()}, Approvers: map[string][]ed25519.PublicKey{},
		MinApprovals: 1, Clock: h.Now}
	for i, u := range harnessUsers {
		h.Tokens["token-"+u.name] = &authn.Principal{Tenant: "workshop", Subject: u.name, Name: u.name, Groups: u.groups, Roles: u.roles, StitRoles: u.stit, AMR: u.amr, Risk: "low"}
		dev := keys.FromSeed("device", byte(100+i))
		h.Devices[u.name] = dev.Private
		h.Signer.Approvers[u.name] = []ed25519.PublicKey{dev.Public()}
	}
	// A second sign-in of pera: another session of the same person.
	h.Tokens["token-pera-2"] = &authn.Principal{Tenant: "workshop", Subject: "pera", Name: "pera", Groups: []string{"dev"}, StitRoles: []string{authn.RoleOperator}, AMR: []string{"pwd"}, Risk: "low"}
	h.Tokens["token-rival"] = &authn.Principal{Tenant: "rival", Subject: "rita", StitRoles: []string{authn.RoleOperator, authn.RoleAuditor, authn.RoleServiceOwner, authn.RoleSecurityReviewer}, AMR: []string{"hwk"}, Risk: "low"}
	h.Devices["rita"] = keys.FromSeed("device", 99).Private

	if m, ok := st.(*store.Memory); ok {
		m.Clock = h.Now
	}
	h.Server = New(Config{TrustDomain: "stit.test", Relays: []string{"relay.stit.test:7443"},
		SCIMTokens:         map[string]string{SCIMTokenHash("scim-workshop"): "workshop", SCIMTokenHash("scim-rival"): "rival"},
		TenantEnvironments: map[string][]string{"workshop": {"production", "staging"}}}, st, &clockedAuth{h: h}, k, h.Signer)
	h.Server.Clock = h.Now
	h.Server.Anchor = h.Anchor
	h.Server.Peer = func(r *http.Request) (identity.ID, error) {
		v := r.Header.Get(PeerHeader)
		if v == "" {
			return identity.ID{}, errors.New("no peer")
		}
		id, err := identity.Parse(v)
		if err != nil || id.TrustDomain != "stit.test" {
			return identity.ID{}, errors.New("bad peer")
		}
		return id, nil
	}
	h.Trust = keys.NewTrust("stit.test", h.Server.Config.Issuer, k.Grant, k.Lease, k.Revocation, k.Bundle, cosign)
	h.Trust.Audit = map[string]string{k.Audit.ID: b64(k.Audit.Public())}
	h.API = h.Server.Handler()
	h.Instance = h.Server.InstanceHandler()
	return h
}

// clockedAuth stamps principals with an authentication time relative to the
// harness clock, so freshness rules can be exercised.
type clockedAuth struct{ h *Harness }

func (a *clockedAuth) Verify(ctx context.Context, raw string) (*authn.Principal, error) {
	p, err := a.h.Tokens.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	if p.AuthTime.IsZero() {
		p.AuthTime = a.h.Now().Add(-time.Minute)
	}
	return p, nil
}

// Now is the harness clock.
func (h *Harness) Now() time.Time {
	if h.Real {
		return time.Now()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

// Advance moves the clock.
func (h *Harness) Advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

// Result is a decoded API response.
type Result struct {
	Status int
	Header http.Header
	Raw    []byte
	Body   map[string]any
}

// Code is the error code of a failed call.
func (r Result) Code() string {
	e, _ := r.Body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// Into decodes the body into v.
func (r Result) Into(v any) error { return json.Unmarshal(r.Raw, v) }

// Opt adjusts a request.
type Opt func(*http.Request)

// Header sets a header.
func Header(k, v string) Opt { return func(r *http.Request) { r.Header.Set(k, v) } }

// Do calls the administrative API as a user.
func (h *Harness) Do(user, method, path string, body any, opts ...Opt) Result {
	return h.call(h.API, method, path, body, append([]Opt{Header("Authorization", "Bearer token-"+user)}, opts...)...)
}

// SCIM calls the provisioning API with a provider token.
func (h *Harness) SCIM(token, method, path string, body any) Result {
	return h.call(h.API, method, path, body, Header("Authorization", "Bearer "+token), Header("Content-Type", "application/scim+json"))
}

// WithProof adds a proof of possession made with the user's device key.
func (h *Harness) WithProof(user string) Opt {
	return func(r *http.Request) {
		subject := user
		if user == "rival" {
			subject = "rita"
		}
		p, _ := grant.Prove("token-"+user, ProofAudience, h.Devices[subject], h.Now())
		r.Header.Set(ProofHeader, p)
	}
}

// AsPeer calls the instance API with a workload identity.
func (h *Harness) AsPeer(id identity.ID, method, path string, body any, opts ...Opt) Result {
	return h.call(h.Instance, method, path, body, append([]Opt{Header(PeerHeader, id.String())}, opts...)...)
}

func (h *Harness) call(handler http.Handler, method, path string, body any, opts ...Opt) Result {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	res := Result{Status: rec.Code, Header: rec.Header(), Raw: rec.Body.Bytes()}
	json.Unmarshal(res.Raw, &res.Body)
	return res
}

// RegisterDevice registers the user's device key.
func (h *Harness) RegisterDevice(user string) Result {
	return h.Do(user, "POST", "/v1/devices", map[string]string{"name": user + "-laptop"}, h.WithProof(user))
}

// Propose stores a revision as olga, approves it as vera (with a signature
// the independent signer can verify) and returns its number and hash.
func (h *Harness) Propose(source []byte) (int64, string, Result) {
	r := h.Do("olga", "POST", "/v1/policies", map[string]any{"source": string(source), "summary": "test"})
	if r.Status != http.StatusCreated && r.Status != http.StatusOK {
		return 0, "", r
	}
	number := int64(r.Body["number"].(float64))
	hash := r.Body["hash"].(string)
	return number, hash, r
}

// Approve approves a revision as the given reviewer.
func (h *Harness) Approve(reviewer string, number int64, hash string) Result {
	sig := signer.SignApproval("workshop", "production", hash, h.Devices[reviewer])
	return h.Do(reviewer, "POST", "/v1/policies/"+itoa(number)+"/approvals", map[string]any{"hash": hash, "comment": "reviewed", "signature": sig})
}

// Release proposes, approves and releases a policy, then drives the rollout
// to completion with the given instances acknowledging every bundle.
func (h *Harness) Release(source []byte, instances ...*FakeInstance) (int64, Result) {
	number, hash, r := h.Propose(source)
	if number == 0 {
		return 0, r
	}
	if a := h.Approve("vera", number, hash); a.Status != http.StatusCreated && a.Code() != "already_approved" {
		return 0, a
	}
	rel := h.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
	if rel.Status != http.StatusAccepted {
		return 0, rel
	}
	for round := 0; round < 12; round++ {
		for _, i := range instances {
			i.Sync()
		}
		h.Server.Tick(context.Background(), "workshop", "production")
	}
	return number, rel
}

// FakeInstance is an enforcement point that verifies bundles exactly like a
// real one (same verifier, same trust root) and reports honestly.
type FakeInstance struct {
	H        *Harness
	ID       identity.ID
	Verifier *bundle.Verifier
	State    bundle.State
	Manifest *bundle.Manifest
	Epoch    int64
	Lease    string
	acks     []bundle.Ack
	Events   []audit.Event
	// Refuse makes the instance reject every bundle (a broken agent).
	Refuse bool
	// Inventory and Evidence are sent with the next sync.
	Inventory json.RawMessage
	Evidence  []ProbeEvidence
	// ClockOffset is how far the instance's clock is ahead.
	ClockOffset time.Duration
	// Latency is reported as the decision times under the active policy.
	Latency *timing.Histogram
	// Answers are reported as the response times of the applications behind.
	Answers Answers
	Last    SyncResponse
}

// NewInstance creates a connector or agent of the harness.
func (h *Harness) NewInstance(id identity.ID) *FakeInstance {
	root, _ := h.Trust.BundleRoot()
	target := targetOf(id.Role, id.Site)
	return &FakeInstance{H: h, ID: id, Verifier: &bundle.Verifier{Root: root, Tenant: id.Tenant, Environment: id.Environment, Targets: []string{target}, AgentVersion: "1.0.0", Clock: h.Now}}
}

// Sync performs one sync round and applies what comes back.
func (f *FakeInstance) Sync() Result {
	req := SyncRequest{Instance: f.ID.Name, Kind: f.ID.Role, Version: "1.0.0", Revision: f.State.Revision, BundleHash: f.State.Hash, RevocationEpoch: f.Epoch,
		SentAt: f.H.Now().Add(f.ClockOffset).Unix(), Acks: f.acks, Events: f.Events, Inventory: f.Inventory, Evidence: f.Evidence}
	if f.Latency != nil && f.Manifest != nil {
		var m struct {
			Policy PolicyRef `json:"policy"`
		}
		json.Unmarshal(f.Manifest.Content, &m)
		raw, _ := json.Marshal(map[string]any{"policy": m.Policy.Hash, "counts": f.Latency.Counts()})
		json.Unmarshal(raw, &req.Latency)
	}
	if len(f.Answers.Counts) > 0 && f.Manifest != nil {
		var m struct {
			Policy PolicyRef `json:"policy"`
		}
		json.Unmarshal(f.Manifest.Content, &m)
		raw, _ := json.Marshal(map[string]any{"policy": m.Policy.Hash, "counts": f.Answers.Counts, "failed": f.Answers.Failed})
		json.Unmarshal(raw, &req.Answers)
	}
	res := f.H.AsPeer(f.ID, "POST", "/agent/v1/sync", req)
	if res.Status != http.StatusOK {
		return res
	}
	f.acks, f.Inventory, f.Evidence = nil, nil, nil
	var resp SyncResponse
	res.Into(&resp)
	f.Last = resp
	f.Lease = resp.Lease
	if len(resp.Bundle) > 0 && string(resp.Bundle) != "null" {
		env, err := bundle.Parse(resp.Bundle)
		ack := bundle.Ack{Instance: f.ID.Name, At: f.H.Now().Unix()}
		var m *bundle.Manifest
		if err == nil {
			m, err = f.Verifier.Verify(env, bundle.State{Revision: f.State.Revision, Hash: f.State.Hash, RevocationEpoch: f.Epoch})
		}
		if err == nil && f.Refuse {
			err = errors.New("refused")
		}
		if err != nil {
			ack.Status, ack.Reason = "rejected", bundle.ReasonOf(err)
			if f.Refuse {
				ack.Reason = "bundle_malformed"
			}
			if rev, perr := peek(resp.Bundle); perr == nil {
				ack.Revision = rev
			}
		} else {
			f.Manifest = m
			f.State = bundle.State{Revision: m.Revision, Hash: env.Hash(), RevocationEpoch: m.Revocations.Epoch}
			if m.Revocations.Epoch > f.Epoch {
				f.Epoch = m.Revocations.Epoch
			}
			ack.Status, ack.Revision, ack.Hash = "active", m.Revision, f.State.Hash
		}
		f.acks = append(f.acks, ack)
	}
	if len(resp.Revocations) > 0 && string(resp.Revocations) != "null" {
		var n struct {
			Payload string `json:"payload"`
		}
		json.Unmarshal(resp.Revocations, &n)
		var notice struct {
			Set struct {
				Epoch int64 `json:"epoch"`
			} `json:"set"`
		}
		if raw, err := unb64(n.Payload); err == nil && json.Unmarshal(raw, &notice) == nil && notice.Set.Epoch > f.Epoch {
			f.Epoch = notice.Set.Epoch
		}
	}
	if resp.EventsAcked > 0 {
		kept := f.Events[:0]
		for _, e := range f.Events {
			if e.Seq > resp.EventsAcked {
				kept = append(kept, e)
			}
		}
		f.Events = kept
	}
	return res
}

func peek(raw json.RawMessage) (int64, error) {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, err
	}
	p, err := unb64(env.Payload)
	if err != nil {
		return 0, err
	}
	var m struct {
		Revision int64 `json:"revision"`
	}
	err = json.Unmarshal(p, &m)
	return m.Revision, err
}
