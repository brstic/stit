// Package signer is the independent second signer of policy bundles.
//
// The control plane decides what to release; this component decides whether
// what it is asked to sign is what was approved. It runs in its own trust
// domain with its own key and its own memory of what it signed before, so
// taking over the control plane alone is not enough to distribute a policy:
//
//   - the bundle content must be exactly what the approved policy source
//     compiles to - the control plane cannot add a destination, widen a limit
//     or alter a sandbox profile on the way;
//   - the source must carry approvals signed with keys pinned here, by people
//     other than the author;
//   - revisions only grow, and the revocation list a bundle carries can only
//     grow, so an old state cannot be replayed and a revoked key cannot be
//     brought back by a rollback;
//   - a bundle is valid for a bounded time.
package signer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/strictjson"
)

// Approval is one reviewer's signed approval of a policy hash.
type Approval struct {
	Approver  string `json:"approver"`
	Signature string `json:"signature,omitempty"`
}

// ApprovalMessage is what an approver signs. It names the tenant, the
// environment and the exact hash: an approval is valid for nothing else.
func ApprovalMessage(tenant, environment, hash string) []byte {
	return []byte("stit-approval-v1\n" + tenant + "\n" + environment + "\n" + hash)
}

// SignApproval signs an approval with the approver's key.
func SignApproval(tenant, environment, hash string, key crypto.Signer) string {
	sig, err := jose.SignBytes(key, ApprovalMessage(tenant, environment, hash))
	if err != nil {
		return ""
	}
	return jose.B64(sig)
}

// Request asks for a second signature.
type Request struct {
	// Envelope is the bundle, already signed by the control plane.
	Envelope json.RawMessage `json:"envelope"`
	// Source is the policy source the content was compiled from.
	Source    string     `json:"source"`
	Author    string     `json:"author"`
	Approvals []Approval `json:"approvals"`
}

// Error is a refusal with a stable code.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string { return "signer: " + e.Code + ": " + e.Detail }

func refuse(code, format string, a ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// CodeOf extracts the refusal code.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Refusal codes.
const (
	CodeMalformed   = "request_malformed"
	CodeNotReleased = "not_signed_by_control"
	CodeWindow      = "validity_out_of_bounds"
	CodeRevision    = "revision_not_increasing"
	CodeRevocations = "revocations_regress"
	CodeSource      = "source_invalid"
	CodeContent     = "content_differs_from_approved_policy"
	CodeApprovals   = "approvals_insufficient"
	CodeState       = "state_unavailable"
)

type targetState struct {
	Revision    int64          `json:"revision"`
	Revocations revocation.Set `json:"revocations"`
}

// Signer holds the second key.
type Signer struct {
	Key *keys.Key
	// Control lists the release keys of the control plane.
	Control map[string]ed25519.PublicKey
	// Approvers maps a reviewer to the keys they may sign approvals with.
	Approvers map[string][]ed25519.PublicKey
	// MinApprovals is how many distinct reviewers (other than the author)
	// must have signed. Zero disables the check; do that only in a lab.
	MinApprovals int
	// RequireTests refuses a policy that carries no PolicyTest. Tests a policy
	// does carry must pass in any case.
	RequireTests bool
	// MaxValidity bounds notAfter - notBefore.
	MaxValidity time.Duration
	// StatePath is where the signer remembers what it signed. Empty keeps the
	// state in memory.
	StatePath string
	Clock     func() time.Time

	mu    sync.Mutex
	state map[string]targetState
	ready bool
}

func (s *Signer) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}

func (s *Signer) load() error {
	if s.ready {
		return nil
	}
	s.state = map[string]targetState{}
	if s.StatePath != "" {
		raw, err := os.ReadFile(s.StatePath)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return err
		default:
			if err := json.Unmarshal(raw, &s.state); err != nil {
				return err
			}
		}
	}
	s.ready = true
	return nil
}

func (s *Signer) persist() error {
	if s.StatePath == "" {
		return nil
	}
	raw, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.StatePath), 0o700); err != nil {
		return err
	}
	tmp := s.StatePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, s.StatePath)
}

func subset(old, cur []string) bool {
	have := map[string]bool{}
	for _, x := range cur {
		have[x] = true
	}
	for _, x := range old {
		if !have[x] {
			return false
		}
	}
	return true
}

// Cosign verifies the request and adds the second signature.
func (s *Signer) Cosign(_ context.Context, req Request) (*dsse.Envelope, error) {
	env, err := dsse.Parse(req.Envelope)
	if err != nil {
		return nil, refuse(CodeMalformed, "%v", err)
	}
	payload, err := env.Verify(bundle.PayloadType, dsse.TrustRoot{Keys: s.Control, Threshold: 1})
	if err != nil {
		return nil, refuse(CodeNotReleased, "%v", err)
	}
	var m bundle.Manifest
	if err := strictjson.Unmarshal(payload, &m); err != nil {
		return nil, refuse(CodeMalformed, "manifest: %v", err)
	}
	if m.SchemaVersion != bundle.SchemaVersion || m.Tenant == "" || m.Environment == "" || m.Target == "" || m.Revision <= 0 {
		return nil, refuse(CodeMalformed, "incomplete manifest")
	}
	if h, err := bundle.ContentHash(m.Content); err != nil || h != m.ContentHash {
		return nil, refuse(CodeMalformed, "content hash")
	}
	now := s.now().Unix()
	max := s.MaxValidity
	if max == 0 {
		max = time.Hour
	}
	if m.NotAfter <= m.NotBefore || m.NotAfter-m.NotBefore > int64(max/time.Second) || m.NotBefore > now+60 || m.NotAfter <= now {
		return nil, refuse(CodeWindow, "window %d..%d", m.NotBefore, m.NotAfter)
	}

	// The content must be exactly what the source compiles to.
	res, err := compile.Tested(m.Tenant, m.Environment, []byte(req.Source))
	if err != nil {
		for _, i := range res.Issues {
			if i.Severity == policy.SeverityError {
				return nil, refuse(CodeSource, "%s: %s", i.Code, i.Message)
			}
		}
		return nil, refuse(CodeSource, "%v", err)
	}
	if s.RequireTests && compile.Cases(res.Set) == 0 {
		return nil, refuse(CodeSource, "the policy has no tests (PolicyTest) and this signer requires them")
	}
	var content compile.Content
	if err := json.Unmarshal(m.Content, &content); err != nil {
		return nil, refuse(CodeMalformed, "content: %v", err)
	}
	if content.Policy.Hash != res.Hash {
		return nil, refuse(CodeContent, "the bundle names policy %s, the source is %s", content.Policy.Hash, res.Hash)
	}
	wantRaw, err := json.Marshal(res.For(m.Target, content.Policy))
	if err != nil {
		return nil, refuse(CodeMalformed, "%v", err)
	}
	want, err := canon.Canonicalize(wantRaw)
	if err != nil {
		return nil, refuse(CodeMalformed, "%v", err)
	}
	got, err := canon.Canonicalize(m.Content)
	if err != nil || !bytes.Equal(want, got) {
		return nil, refuse(CodeContent, "the content is not what the approved source compiles to for %s", m.Target)
	}

	// Approvals: distinct reviewers, not the author, each with a valid
	// signature over this exact hash made with a key pinned here.
	if s.MinApprovals > 0 {
		valid := map[string]bool{}
		msg := ApprovalMessage(m.Tenant, m.Environment, res.Hash)
		for _, a := range req.Approvals {
			if a.Approver == "" || a.Approver == req.Author {
				continue
			}
			sig, err := jose.UnB64(a.Signature)
			if err != nil {
				continue
			}
			for _, k := range s.Approvers[a.Approver] {
				if ed25519.Verify(k, msg, sig) {
					valid[a.Approver] = true
				}
			}
		}
		if len(valid) < s.MinApprovals {
			return nil, refuse(CodeApprovals, "%d of %d required approvals verified", len(valid), s.MinApprovals)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, refuse(CodeState, "%v", err)
	}
	key := m.Tenant + "/" + m.Environment + "/" + m.Target
	prev := s.state[key]
	if m.Revision <= prev.Revision {
		return nil, refuse(CodeRevision, "revision %d was already signed (last %d)", m.Revision, prev.Revision)
	}
	r, p := m.Revocations, prev.Revocations
	if r.Epoch < p.Epoch || !subset(p.Grants, r.Grants) || !subset(p.Sessions, r.Sessions) || !subset(p.Keys, r.Keys) {
		return nil, refuse(CodeRevocations, "the bundle would bring back something that was revoked")
	}
	for sub, t := range p.Subjects {
		if r.Subjects[sub] < t {
			return nil, refuse(CodeRevocations, "the cut-off of %s moves backwards", sub)
		}
	}
	// Remember first, sign second: a signature that exists but is not
	// remembered could be followed by a second bundle with the same revision.
	s.state[key] = targetState{Revision: m.Revision, Revocations: m.Revocations}
	if err := s.persist(); err != nil {
		s.state[key] = prev
		return nil, refuse(CodeState, "%v", err)
	}
	if err := env.Sign(s.Key.ID, s.Key.Signer()); err != nil {
		return nil, refuse(CodeMalformed, "%v", err)
	}
	return env, nil
}

// Handler serves POST /v1/cosign. Mount it behind mutual TLS that only admits
// the control plane.
func (s *Signer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cosign", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			http.Error(w, `{"code":"request_malformed"}`, http.StatusBadRequest)
			return
		}
		var req Request
		if err := json.Unmarshal(raw, &req); err != nil {
			http.Error(w, `{"code":"request_malformed"}`, http.StatusBadRequest)
			return
		}
		env, err := s.Cosign(r.Context(), req)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			json.NewEncoder(w).Encode(map[string]string{"code": CodeOf(err), "detail": err.Error()})
			return
		}
		w.Write(env.Marshal())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

// Client calls a remote signer.
type Client struct {
	URL  string
	HTTP *http.Client
}

// Cosign implements the control plane's cosigner over HTTPS.
func (c *Client) Cosign(ctx context.Context, req Request) (*dsse.Envelope, error) {
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+"/v1/cosign", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/json")
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Code, Detail string }
		json.Unmarshal(raw, &e)
		if e.Code == "" {
			return nil, fmt.Errorf("signer: status %d", resp.StatusCode)
		}
		return nil, &Error{Code: e.Code, Detail: e.Detail}
	}
	return dsse.Parse(raw)
}
