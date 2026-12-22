// Package revocation holds the set of things that must stop working
// immediately: individual grants, whole sessions (with everything derived
// from them), subjects and issuer keys. The set only ever grows within an
// epoch sequence; a policy rollback carries the current set forward so that
// returning to older policy content can never resurrect a revoked credential.
package revocation

import (
	"crypto"
	"encoding/json"
	"errors"
	"maps"
	"sort"
	"sync"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/strictjson"
)

// Set is the serialisable revocation state distributed inside every bundle
// and over the priority channel.
type Set struct {
	// Epoch increases with every change. Verifiers refuse a set older than
	// the one they already hold.
	Epoch    int64    `json:"epoch"`
	Grants   []string `json:"grants,omitempty"`
	Sessions []string `json:"sessions,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	// Subjects maps "tenant/subject" to a unix time; grants issued at or
	// before that instant are void.
	Subjects map[string]int64 `json:"subjects,omitempty"`
	// Workloads maps a workload's name to a unix time; certificates issued to
	// it at or before that instant are void. It comes back with a new one.
	Workloads map[string]int64 `json:"workloads,omitempty"`
}

// AllSubjects in place of a subject name ("tenant/*") voids everything issued
// to anyone in the organisation at or before the instant. It is how a
// control plane restored from an old backup closes the gap it cannot see.
const AllSubjects = "*"

// Subject is what a verifier asks about.
type Subject struct {
	GrantID  string
	Session  string
	Parent   string
	KeyID    string
	Tenant   string
	Subject  string
	IssuedAt int64
}

// List is a concurrency safe, monotonic view of a Set.
type List struct {
	mu        sync.RWMutex
	epoch     int64
	grants    map[string]struct{}
	sessions  map[string]struct{}
	keys      map[string]struct{}
	subjects  map[string]int64
	workloads map[string]int64
}

// NewList returns an empty list.
func NewList() *List {
	return &List{
		grants:    map[string]struct{}{},
		sessions:  map[string]struct{}{},
		keys:      map[string]struct{}{},
		subjects:  map[string]int64{},
		workloads: map[string]int64{},
	}
}

// Epoch returns the highest epoch merged so far.
func (l *List) Epoch() int64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.epoch
}

// Merge adds everything in s. Entries are never removed: merging an older set
// is harmless and cannot shrink the list. It reports whether anything changed.
func (l *List) Merge(s Set) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	changed := false
	for _, g := range s.Grants {
		if _, ok := l.grants[g]; !ok {
			l.grants[g] = struct{}{}
			changed = true
		}
	}
	for _, x := range s.Sessions {
		if _, ok := l.sessions[x]; !ok {
			l.sessions[x] = struct{}{}
			changed = true
		}
	}
	for _, k := range s.Keys {
		if _, ok := l.keys[k]; !ok {
			l.keys[k] = struct{}{}
			changed = true
		}
	}
	for k, t := range s.Subjects {
		if cur, ok := l.subjects[k]; !ok || t > cur {
			l.subjects[k] = t
			changed = true
		}
	}
	for k, t := range s.Workloads {
		if cur, ok := l.workloads[k]; !ok || t > cur {
			l.workloads[k] = t
			changed = true
		}
	}
	if s.Epoch > l.epoch {
		l.epoch = s.Epoch
		changed = true
	}
	return changed
}

// Revoked reports whether the subject is covered by the list. A grant is
// revoked when its own id, its session, its parent session, its signing key
// or its subject (for grants issued before the cut-off) is listed.
func (l *List) Revoked(s Subject) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if _, ok := l.grants[s.GrantID]; ok && s.GrantID != "" {
		return true
	}
	if _, ok := l.sessions[s.Session]; ok && s.Session != "" {
		return true
	}
	if _, ok := l.sessions[s.Parent]; ok && s.Parent != "" {
		return true
	}
	if _, ok := l.keys[s.KeyID]; ok && s.KeyID != "" {
		return true
	}
	if t, ok := l.subjects[s.Tenant+"/"+s.Subject]; ok && s.IssuedAt <= t {
		return true
	}
	if t, ok := l.subjects[s.Tenant+"/"+AllSubjects]; ok && s.Tenant != "" && s.IssuedAt <= t {
		return true
	}
	return false
}

// WorkloadVoid reports whether a certificate issued to the workload at that
// unix time is void. For a caller without a certificate the time is 0.
func (l *List) WorkloadVoid(name string, issuedAt int64) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	t, ok := l.workloads[name]
	return ok && issuedAt <= t
}

// SessionRevoked is a shortcut used by data planes that track live flows.
func (l *List) SessionRevoked(session string) bool {
	return l.Revoked(Subject{Session: session})
}

// Snapshot returns a deterministic copy suitable for signing.
func (l *List) Snapshot() Set {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := Set{Epoch: l.epoch}
	for g := range l.grants {
		s.Grants = append(s.Grants, g)
	}
	for x := range l.sessions {
		s.Sessions = append(s.Sessions, x)
	}
	for k := range l.keys {
		s.Keys = append(s.Keys, k)
	}
	sort.Strings(s.Grants)
	sort.Strings(s.Sessions)
	sort.Strings(s.Keys)
	if len(l.subjects) > 0 {
		s.Subjects = make(map[string]int64, len(l.subjects))
		for k, v := range l.subjects {
			s.Subjects[k] = v
		}
	}
	if len(l.workloads) > 0 {
		s.Workloads = maps.Clone(l.workloads)
	}
	return s
}

// NoticeType is the DSSE payload type of a signed revocation notice.
const NoticeType = "application/vnd.stit.revocations.v1+json"

// Notice is a signed Set scoped to one tenant and environment. Notices travel
// on the priority channel ahead of any bundle: because a notice can only take
// access away, a single revocation key is enough to sign one, and the worst a
// thief of that key can do is deny service.
type Notice struct {
	Tenant      string `json:"tenant"`
	Environment string `json:"environment"`
	IssuedAt    int64  `json:"issuedAt"`
	Set         Set    `json:"set"`
}

// SealNotice wraps and signs a notice.
func SealNotice(n Notice, keyID string, key crypto.Signer) (*dsse.Envelope, error) {
	payload, err := json.Marshal(n)
	if err != nil {
		return nil, err
	}
	e := dsse.New(NoticeType, payload)
	if err := e.Sign(keyID, key); err != nil {
		return nil, err
	}
	return e, nil
}

// OpenNotice verifies a notice against the pinned revocation keys and checks
// that it is addressed to this tenant and environment.
func OpenNotice(e *dsse.Envelope, root dsse.TrustRoot, tenant, environment string) (*Notice, error) {
	payload, err := e.Verify(NoticeType, root)
	if err != nil {
		return nil, err
	}
	var n Notice
	if err := strictjson.Unmarshal(payload, &n); err != nil {
		return nil, err
	}
	if n.Tenant != tenant || n.Environment != environment {
		return nil, errors.New("revocation: notice addressed to another tenant")
	}
	return &n, nil
}
