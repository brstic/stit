// Package bundle implements the signed policy package that the control plane
// distributes to every enforcement point.
//
// A bundle is a DSSE style envelope around a manifest. An agent activates a
// bundle only if a threshold of independently held signer keys signed it, the
// revision is strictly greater than the active one, the content hash matches,
// the activation window is open, the agent is new enough and the embedded
// revocation list is not older than the one already held. Rolling back is
// therefore always a *new* revision with older content and the *current*
// revocation list; a failed rollout can never bring a revoked key back.
package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/strictjson"
)

const (
	// PayloadType identifies a STIT bundle manifest inside the envelope.
	PayloadType = "application/vnd.stit.bundle.v1+json"
	// SchemaVersion is the manifest schema this build understands.
	SchemaVersion = 1
)

// Reason is a stable rejection code reported back to the control plane.
type Reason string

const (
	ReasonMalformed   Reason = "bundle_malformed"
	ReasonSignature   Reason = "bundle_bad_signature"
	ReasonThreshold   Reason = "bundle_signer_threshold"
	ReasonSchema      Reason = "bundle_schema_unsupported"
	ReasonTenant      Reason = "bundle_wrong_tenant"
	ReasonTarget      Reason = "bundle_wrong_target"
	ReasonStale       Reason = "bundle_stale_revision"
	ReasonAgentTooOld Reason = "bundle_agent_too_old"
	ReasonNotYet      Reason = "bundle_not_yet_active"
	ReasonExpired     Reason = "bundle_expired"
	ReasonHash        Reason = "bundle_content_hash_mismatch"
	ReasonRevocations Reason = "bundle_revocation_regression"
)

// Error is a rejection with its reason code.
type Error struct {
	Reason Reason
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return string(e.Reason)
	}
	return string(e.Reason) + ": " + e.Detail
}

func reject(r Reason, format string, a ...any) error {
	return &Error{Reason: r, Detail: fmt.Sprintf(format, a...)}
}

// ReasonOf extracts the rejection code.
func ReasonOf(err error) Reason {
	var be *Error
	if errors.As(err, &be) {
		return be.Reason
	}
	return ""
}

// Manifest is the signed payload.
type Manifest struct {
	SchemaVersion   int             `json:"schemaVersion"`
	Tenant          string          `json:"tenant"`
	Environment     string          `json:"environment"`
	Revision        int64           `json:"revision"`
	Target          string          `json:"target"`
	MinAgentVersion string          `json:"minAgentVersion"`
	CreatedAt       int64           `json:"createdAt"`
	NotBefore       int64           `json:"notBefore"`
	NotAfter        int64           `json:"notAfter"`
	ContentHash     string          `json:"contentHash"`
	Content         json.RawMessage `json:"content"`
	Revocations     revocation.Set  `json:"revocations"`
	RollbackOf      int64           `json:"rollbackOf,omitempty"`
}

// Envelope, Signature and TrustRoot are the shared DSSE types.
type (
	Envelope  = dsse.Envelope
	Signature = dsse.Signature
	TrustRoot = dsse.TrustRoot
)

// ContentHash returns "sha256:<hex>" over the canonical form of content.
func ContentHash(content json.RawMessage) (string, error) {
	c, err := canon.Canonicalize(content)
	if err != nil {
		return "", err
	}
	return "sha256:" + canon.HashBytes(c), nil
}

// Seal fills in the content hash and schema version and returns an unsigned
// envelope. Signers add their signatures with Sign.
func Seal(m Manifest) (*Envelope, error) {
	if m.Tenant == "" || m.Environment == "" || m.Revision <= 0 || m.Target == "" {
		return nil, errors.New("bundle: tenant, environment, target and a positive revision are required")
	}
	if m.NotAfter <= m.NotBefore {
		return nil, errors.New("bundle: empty activation window")
	}
	if len(m.Content) == 0 {
		return nil, errors.New("bundle: empty content")
	}
	h, err := ContentHash(m.Content)
	if err != nil {
		return nil, err
	}
	m.SchemaVersion = SchemaVersion
	m.ContentHash = h
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return dsse.New(PayloadType, payload), nil
}

// Parse decodes an envelope strictly.
func Parse(raw []byte) (*Envelope, error) {
	e, err := dsse.Parse(raw)
	if err != nil {
		return nil, reject(ReasonMalformed, "%v", err)
	}
	return e, nil
}

// State is what an agent remembers about its active configuration.
type State struct {
	Revision        int64  `json:"revision"`
	Hash            string `json:"hash"`
	RevocationEpoch int64  `json:"revocationEpoch"`
}

// Verifier checks bundles for one agent.
type Verifier struct {
	Root         TrustRoot
	Tenant       string
	Environment  string
	Targets      []string // targets this agent belongs to, e.g. "all", "site:belgrade-dc"
	AgentVersion string
	Clock        func() time.Time
}

func (v *Verifier) now() time.Time {
	if v.Clock != nil {
		return v.Clock()
	}
	return time.Now()
}

// Authenticate checks signatures and static properties and returns the
// manifest. It does not look at revision ordering; use Verify for activation.
func (v *Verifier) Authenticate(e *Envelope) (*Manifest, error) {
	payload, err := e.Verify(PayloadType, v.Root)
	switch {
	case errors.Is(err, dsse.ErrSignature):
		return nil, reject(ReasonSignature, "%v", err)
	case errors.Is(err, dsse.ErrThreshold):
		return nil, reject(ReasonThreshold, "%v", err)
	case err != nil:
		return nil, reject(ReasonMalformed, "%v", err)
	}
	var m Manifest
	if err := strictjson.Unmarshal(payload, &m); err != nil {
		return nil, reject(ReasonMalformed, "manifest: %v", err)
	}
	if m.SchemaVersion != SchemaVersion {
		return nil, reject(ReasonSchema, "schema %d", m.SchemaVersion)
	}
	if m.Tenant != v.Tenant || m.Environment != v.Environment {
		return nil, reject(ReasonTenant, "")
	}
	targeted := false
	for _, t := range v.Targets {
		if t == m.Target {
			targeted = true
		}
	}
	if !targeted {
		return nil, reject(ReasonTarget, "%s", m.Target)
	}
	h, err := ContentHash(m.Content)
	if err != nil || h != m.ContentHash {
		return nil, reject(ReasonHash, "")
	}
	if m.MinAgentVersion != "" && CompareVersions(v.AgentVersion, m.MinAgentVersion) < 0 {
		return nil, reject(ReasonAgentTooOld, "need %s, have %s", m.MinAgentVersion, v.AgentVersion)
	}
	return &m, nil
}

// Verify decides whether e may replace the configuration described by cur.
func (v *Verifier) Verify(e *Envelope, cur State) (*Manifest, error) {
	m, err := v.Authenticate(e)
	if err != nil {
		return nil, err
	}
	if m.Revision <= cur.Revision {
		return nil, reject(ReasonStale, "revision %d, active %d", m.Revision, cur.Revision)
	}
	if m.Revocations.Epoch < cur.RevocationEpoch {
		return nil, reject(ReasonRevocations, "epoch %d, held %d", m.Revocations.Epoch, cur.RevocationEpoch)
	}
	now := v.now().Unix()
	if now < m.NotBefore {
		return nil, reject(ReasonNotYet, "")
	}
	if now >= m.NotAfter {
		return nil, reject(ReasonExpired, "")
	}
	return m, nil
}

// StillValid reports whether an already active manifest may keep being used
// at the current time. Enforcement points call it on every decision so that a
// bundle past its expiry stops granting anything even when no newer bundle
// can be fetched.
func (v *Verifier) StillValid(m *Manifest) bool {
	return v.now().Unix() < m.NotAfter
}

// CompareVersions compares dotted numeric versions; missing parts are zero and
// any pre-release suffix is ignored.
func CompareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func versionParts(s string) [3]int {
	var out [3]int
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	for i, p := range strings.SplitN(s, ".", 3) {
		n, err := strconv.Atoi(p)
		if err != nil {
			return [3]int{}
		}
		out[i] = n
	}
	return out
}

// Ack is what an instance reports after trying to apply a bundle: either the
// hash that is really active or the reason it refused.
type Ack struct {
	Instance string `json:"instance"`
	Revision int64  `json:"revision"`
	Hash     string `json:"hash,omitempty"`
	Status   string `json:"status"` // "active" or "rejected"
	Reason   Reason `json:"reason,omitempty"`
	At       int64  `json:"at"`
}

// Dir is a directory holding the active bundle. Activation prepares the new
// bundle next to the old one and switches with a single rename, so a crash at
// any point leaves either the old or the new configuration, never a mixture.
type Dir struct {
	Path string
}

const activeName = "active.json"

// Load returns the active envelope, or nil when none has been activated yet.
func (d Dir) Load() (*Envelope, error) {
	raw, err := os.ReadFile(filepath.Join(d.Path, activeName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// Activate atomically replaces the active bundle.
func (d Dir) Activate(e *Envelope) error {
	if err := os.MkdirAll(d.Path, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(d.Path, "pending-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(e.Marshal()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(d.Path, activeName)); err != nil {
		return err
	}
	if dir, err := os.Open(d.Path); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}

// Apply runs the complete agent side procedure: verify against the current
// state, activate atomically and produce the acknowledgement to publish.
func Apply(v *Verifier, d Dir, instance string, raw []byte, cur State) (*Manifest, State, Ack) {
	ack := Ack{Instance: instance, At: v.now().Unix(), Status: "rejected"}
	e, err := Parse(raw)
	if err != nil {
		ack.Reason = ReasonOf(err)
		return nil, cur, ack
	}
	m, err := v.Verify(e, cur)
	if err != nil {
		ack.Reason = ReasonOf(err)
		if pm, perr := peekRevision(e); perr == nil {
			ack.Revision = pm
		}
		return nil, cur, ack
	}
	ack.Revision = m.Revision
	if err := d.Activate(e); err != nil {
		ack.Reason = Reason("bundle_activation_failed")
		return nil, cur, ack
	}
	next := State{Revision: m.Revision, Hash: e.Hash(), RevocationEpoch: m.Revocations.Epoch}
	ack.Status, ack.Hash = "active", next.Hash
	return m, next, ack
}

func peekRevision(e *Envelope) (int64, error) {
	payload, err := jose.UnB64(e.Payload)
	if err != nil {
		return 0, err
	}
	var p struct {
		Revision int64 `json:"revision"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return 0, err
	}
	return p.Revision, nil
}
