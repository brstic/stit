// Package enforce is the part every Go enforcement point (public gateway,
// operation broker, egress proxy) shares: it keeps the last verified policy
// bundle, the revocation list and the lease, and hands out a decision engine
// that stops allowing anything the moment the bundle expires.
//
// Decisions are local. The control plane is only a source of signed bundles;
// when it is unreachable the engine keeps working on the active bundle until
// its expiry and then denies. A bundle that fails verification changes
// nothing: the previous one stays active.
package enforce

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/lease"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/timing"
)

// Active is a verified, activated policy.
type Active struct {
	Engine   *decision.Engine
	Set      *policy.Set
	Content  *compile.Content
	Manifest *bundle.Manifest
	// Timing counts how long decisions under this policy take. It goes on
	// over renewed bundles of the same policy and starts anew with another.
	Timing *timing.Histogram
	// Answers counts how long the application behind took to answer under
	// this policy, Failed how many of them were server errors or none at all.
	Answers *timing.Histogram
	Failed  *atomic.Int64
}

// Source gives an enforcement point its current policy.
type Source interface {
	// Current returns the active policy, or nil when there is none.
	Current() *Active
	// Revoked returns the revocation list.
	Revoked() *revocation.List
	// LeaseValid reports whether the control plane was heard from recently
	// enough to serve critical operations.
	LeaseValid() bool
}

// Fixed is a Source with a constant policy. Tests and tools use it.
type Fixed struct {
	Active *Active
	List   *revocation.List
	Lease  bool
}

func (f *Fixed) Current() *Active { return f.Active }
func (f *Fixed) Revoked() *revocation.List {
	if f.List == nil {
		f.List = revocation.NewList()
	}
	return f.List
}
func (f *Fixed) LeaseValid() bool { return f.Lease }

// NewFixed compiles source into a Fixed source.
func NewFixed(tenant, environment string, source []byte, ledger budget.Ledger, clock func() time.Time) (*Fixed, error) {
	res, err := compile.Source(tenant, environment, source)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", err, res.Issues)
	}
	c := res.For(compile.TargetEdge, compile.PolicyRef{Number: 1, Hash: res.Hash})
	return &Fixed{Active: &Active{Engine: &decision.Engine{Set: res.Set, Revision: 1, Ledger: ledger, Clock: clock}, Set: res.Set, Content: &c}, List: revocation.NewList(), Lease: true}, nil
}

// SyncRequest and SyncResponse mirror the control channel (contracts §7).
type SyncRequest struct {
	Instance        string        `json:"instance"`
	Kind            string        `json:"kind"`
	Version         string        `json:"version"`
	Revision        int64         `json:"revision"`
	BundleHash      string        `json:"bundleHash"`
	RevocationEpoch int64         `json:"revocationEpoch"`
	Wait            int           `json:"wait"`
	SentAt          int64         `json:"sentAt"`
	Acks            []bundle.Ack  `json:"acks,omitempty"`
	Events          []audit.Event `json:"events,omitempty"`
	Latency         *Latency      `json:"latency,omitempty"`
	Answers         *Answers      `json:"answers,omitempty"`
}

// Answers is how the applications behind answered since Policy became active.
type Answers struct {
	Policy string        `json:"policy"`
	Counts timing.Counts `json:"counts"`
	Failed int64         `json:"failed"`
}

// Latency is how long decisions took since Policy became active.
type Latency struct {
	Policy string        `json:"policy"`
	Counts timing.Counts `json:"counts"`
}

type SyncResponse struct {
	Bundle      json.RawMessage `json:"bundle"`
	Revocations json.RawMessage `json:"revocations"`
	Lease       string          `json:"lease"`
	EventsAcked int64           `json:"eventsAcked"`
}

// Transport performs one sync call.
type Transport func(ctx context.Context, req SyncRequest) (*SyncResponse, error)

// HTTPTransport calls the control plane over mutual TLS.
func HTTPTransport(url string, tlsConfig *tls.Config) Transport {
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second}}
	return func(ctx context.Context, req SyncRequest) (*SyncResponse, error) {
		body, _ := json.Marshal(req)
		hr, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/agent/v1/sync", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		hr.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(hr)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("enforce: control plane answered %d", resp.StatusCode)
		}
		var out SyncResponse
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		return &out, nil
	}
}

// Runner keeps an enforcement point in sync with the control plane.
type Runner struct {
	ID      identity.ID
	Version string
	Trust   *keys.Trust
	// Dir persists the active bundle across restarts (optional).
	Dir       *bundle.Dir
	Ledger    budget.Ledger
	Transport Transport
	// Queue holds events for the control plane (optional).
	Queue *audit.Queue
	Clock func() time.Time
	// Wait is the long-poll duration in seconds.
	Wait int
	// OnActivate is called after a bundle becomes active.
	OnActivate func(*Active)
	// OnReject is called when a bundle was not taken; the one in force
	// stays. The control plane is told as well.
	OnReject func(revision int64, err error)
	// OnContact is called by Run when the control plane stops answering or
	// fails in another way than before, and with nil when it answers again.
	OnContact func(error)

	mu       sync.Mutex
	verifier *bundle.Verifier
	state    bundle.State
	acks     []bundle.Ack
	active   atomic.Pointer[Active]
	list     *revocation.List
	leaseExp atomic.Int64
	leaseKey map[string][]byte
	init     sync.Once
	initErr  error
	// confirmed: the control plane answered at least once in this process
	// lifetime. What was read from disk before that may be a restored
	// backup, older than a revocation, and authorises nothing.
	confirmed atomic.Bool
}

// Confirmed reports whether the control plane has answered since start.
func (r *Runner) Confirmed() bool { return r.confirmed.Load() }

func (r *Runner) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

func (r *Runner) setup() error {
	r.init.Do(func() {
		root, err := r.Trust.BundleRoot()
		if err != nil {
			r.initErr = err
			return
		}
		target := compile.TargetEdge
		if r.ID.Role == identity.RoleConnector || r.ID.Role == identity.RoleAgent {
			target = compile.SiteTarget(r.ID.Site)
		}
		r.verifier = &bundle.Verifier{Root: root, Tenant: r.ID.Tenant, Environment: r.ID.Environment, Targets: []string{target}, AgentVersion: r.Version, Clock: r.Clock}
		r.list = revocation.NewList()
		if r.Dir != nil {
			if raw, err := os.ReadFile(filepath.Join(r.Dir.Path, noticeName)); err == nil {
				r.mergeNotice(raw)
			}
			// A bundle from disk is verified exactly like one from the
			// network; an expired or tampered file activates nothing.
			if env, err := r.Dir.Load(); err == nil && env != nil {
				if m, err := r.verifier.Authenticate(env); err == nil {
					r.list.Merge(m.Revocations)
					r.state = bundle.State{Revision: m.Revision, Hash: env.Hash(), RevocationEpoch: m.Revocations.Epoch}
					if r.verifier.StillValid(m) {
						r.activate(m)
					}
				}
			}
		}
	})
	return r.initErr
}

func (r *Runner) activate(m *bundle.Manifest) error {
	set, content, err := compile.FromContent(r.ID.Tenant, r.ID.Environment, m.Content)
	if err != nil {
		return err
	}
	a := &Active{
		Engine: &decision.Engine{Set: set, Revision: content.Policy.Number, NotAfter: time.Unix(m.NotAfter, 0), Ledger: r.Ledger, Clock: r.Clock},
		Set:    set, Content: content, Manifest: m, Timing: new(timing.Histogram),
		Answers: new(timing.Histogram), Failed: new(atomic.Int64),
	}
	if was := r.active.Load(); was != nil && was.Content.Policy.Hash == content.Policy.Hash {
		a.Timing, a.Answers, a.Failed = was.Timing, was.Answers, was.Failed
	}
	r.active.Store(a)
	if r.OnActivate != nil {
		r.OnActivate(a)
	}
	return nil
}

// Answered counts one answer of an application, or its absence.
func (a *Active) Answered(took time.Duration, failed bool) {
	if a.Answers == nil {
		return
	}
	a.Answers.Observe(took)
	if failed {
		a.Failed.Add(1)
	}
}

// Current implements Source. A bundle past its expiry is not current.
func (r *Runner) Current() *Active {
	if r.setup() != nil || !r.confirmed.Load() {
		return nil
	}
	return r.active.Load()
}

// Revoked implements Source.
func (r *Runner) Revoked() *revocation.List {
	r.setup()
	return r.list
}

// LeaseValid implements Source.
func (r *Runner) LeaseValid() bool {
	return r.now().Unix() < r.leaseExp.Load()
}

// State returns the revision and hash of the active bundle.
func (r *Runner) State() bundle.State {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Once performs one sync round.
func (r *Runner) Once(ctx context.Context) error {
	if err := r.setup(); err != nil {
		return err
	}
	r.mu.Lock()
	req := SyncRequest{Instance: r.ID.Name, Kind: r.ID.Role, Version: r.Version, Revision: r.state.Revision, BundleHash: r.state.Hash,
		RevocationEpoch: r.list.Epoch(), Wait: r.Wait, SentAt: r.now().Unix(), Acks: r.acks}
	if r.Queue != nil {
		req.Events = r.Queue.Pending(500)
	}
	if a := r.active.Load(); a != nil {
		if c := a.Timing.Counts(); len(c) > 0 {
			req.Latency = &Latency{Policy: a.Content.Policy.Hash, Counts: c}
		}
		// Failures first: one counted in between must not exceed the total.
		failed := a.Failed.Load()
		if c := a.Answers.Counts(); len(c) > 0 {
			req.Answers = &Answers{Policy: a.Content.Policy.Hash, Counts: c, Failed: failed}
		}
	}
	r.mu.Unlock()
	resp, err := r.Transport(ctx, req)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.acks = nil
	if r.Queue != nil && resp.EventsAcked > 0 {
		r.Queue.Ack(resp.EventsAcked)
	}
	if len(resp.Revocations) > 0 && string(resp.Revocations) != "null" {
		if r.mergeNotice(resp.Revocations) && r.Dir != nil {
			// Kept across restarts: a restarted instance must not forget a
			// revocation only because the bundle on disk predates it.
			tmp := filepath.Join(r.Dir.Path, noticeName+".tmp")
			if os.MkdirAll(r.Dir.Path, 0o700) == nil && os.WriteFile(tmp, resp.Revocations, 0o600) == nil {
				os.Rename(tmp, filepath.Join(r.Dir.Path, noticeName))
			}
		}
	}
	if len(resp.Bundle) > 0 && string(resp.Bundle) != "null" {
		ack := bundle.Ack{Instance: r.ID.Name, At: r.now().Unix()}
		env, err := bundle.Parse(resp.Bundle)
		var m *bundle.Manifest
		if err == nil {
			cur := r.state
			cur.RevocationEpoch = r.list.Epoch()
			if m, err = r.verifier.Verify(env, cur); err == nil {
				// Prepare the new configuration completely before switching.
				if _, _, cerr := compile.FromContent(r.ID.Tenant, r.ID.Environment, m.Content); cerr != nil {
					err = &bundle.Error{Reason: bundle.ReasonMalformed, Detail: cerr.Error()}
				}
			}
		}
		if err != nil {
			ack.Status, ack.Reason = "rejected", bundle.ReasonOf(err)
			if ack.Reason == "" {
				ack.Reason = bundle.ReasonMalformed
			}
			var peek struct {
				Payload string `json:"payload"`
			}
			if json.Unmarshal(resp.Bundle, &peek) == nil {
				if raw, perr := b64(peek.Payload); perr == nil {
					var pm struct {
						Revision int64 `json:"revision"`
					}
					json.Unmarshal(raw, &pm)
					ack.Revision = pm.Revision
				}
			}
			if r.OnReject != nil {
				r.OnReject(ack.Revision, err)
			}
		} else {
			if r.Dir != nil {
				if err := r.Dir.Activate(env); err != nil {
					return err
				}
			}
			r.list.Merge(m.Revocations)
			r.state = bundle.State{Revision: m.Revision, Hash: env.Hash(), RevocationEpoch: m.Revocations.Epoch}
			if err := r.activate(m); err != nil {
				return err
			}
			ack.Status, ack.Revision, ack.Hash = "active", m.Revision, r.state.Hash
		}
		r.acks = append(r.acks, ack)
	}
	if resp.Lease != "" {
		lk, err := r.Trust.LeaseKeys()
		if err == nil {
			if c, err := lease.Verify(resp.Lease, lk, r.ID.Tenant, r.ID.Environment, r.ID.Name, r.now()); err == nil && r.list.Epoch() >= c.RevocationEpoch {
				r.leaseExp.Store(c.Expires)
			}
		}
	}
	r.confirmed.Store(true)
	return nil
}

const noticeName = "revocations.json"

// mergeNotice verifies a signed revocation notice and merges it. It reports
// whether the notice was authentic.
func (r *Runner) mergeNotice(raw []byte) bool {
	env, err := dsse.Parse(raw)
	if err != nil {
		return false
	}
	root, err := r.Trust.RevocationRoot()
	if err != nil {
		return false
	}
	n, err := revocation.OpenNotice(env, root, r.ID.Tenant, r.ID.Environment)
	if err != nil {
		return false
	}
	r.list.Merge(n.Set)
	return true
}

// Run syncs until ctx ends, backing off after failures.
func (r *Runner) Run(ctx context.Context) {
	delay := 500 * time.Millisecond
	last := ""
	for ctx.Err() == nil {
		err := r.Once(ctx)
		now := ""
		if err != nil {
			now = err.Error()
		}
		if now != last && ctx.Err() == nil && r.OnContact != nil {
			r.OnContact(err)
		}
		last = now
		wait := 2 * time.Second
		if r.Wait > 0 {
			wait = 50 * time.Millisecond
		}
		if err != nil {
			wait = delay
			if delay < 15*time.Second {
				delay *= 2
			}
		} else {
			delay = 500 * time.Millisecond
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

// ErrNoPolicy is returned by helpers when nothing is active.
var ErrNoPolicy = errors.New("enforce: no active policy")

func b64(s string) ([]byte, error) { return joseUnB64(s) }
