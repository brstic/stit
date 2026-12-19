// Package audit holds the parts of the audit trail that live outside the
// primary database: signed checkpoints anchored in an independent store, the
// bounded local queue enforcement points write to, and gap detection for
// event streams.
//
// The chain of events itself is kept by the store. A hash chain alone only
// proves internal consistency: somebody who can rewrite the table can rewrite
// the whole chain. Checkpoints signed with a key the database does not hold
// and stored somewhere else make such a rewrite, or a truncation, detectable.
package audit

import (
	"bufio"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/strictjson"
)

// CheckpointType is the DSSE payload type of a checkpoint.
const CheckpointType = "application/vnd.stit.audit-checkpoint.v1+json"

// Checkpoint commits to the state of one tenant's chain.
type Checkpoint struct {
	Tenant string `json:"tenant"`
	Seq    int64  `json:"seq"`
	Hash   string `json:"hash"`
	Time   int64  `json:"time"`
}

// Anchor is an append-only store that is independent of the primary
// database: another account, another system, write-once storage.
type Anchor interface {
	Append(ctx context.Context, tenant string, envelope []byte) error
	List(ctx context.Context, tenant string) ([][]byte, error)
}

// Seal signs a checkpoint.
func Seal(c Checkpoint, keyID string, key crypto.Signer) ([]byte, error) {
	payload, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	env := dsse.New(CheckpointType, payload)
	if err := env.Sign(keyID, key); err != nil {
		return nil, err
	}
	return env.Marshal(), nil
}

// Open verifies a checkpoint envelope.
func Open(raw []byte, root dsse.TrustRoot) (*Checkpoint, error) {
	env, err := dsse.Parse(raw)
	if err != nil {
		return nil, err
	}
	payload, err := env.Verify(CheckpointType, root)
	if err != nil {
		return nil, err
	}
	var c Checkpoint
	if err := strictjson.Unmarshal(payload, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// Result of verifying a tenant's trail.
type Result struct {
	Events      int   `json:"events"`
	Checkpoints int   `json:"checkpoints"`
	LastSeq     int64 `json:"lastSeq"`
	// PrunedThrough is the last sequence deleted under retention (0: none).
	PrunedThrough int64  `json:"prunedThrough,omitempty"`
	OK            bool   `json:"ok"`
	Problem       string `json:"problem,omitempty"`
}

// Verify checks a complete export of a tenant's events (ascending, starting
// at sequence 1) against itself and against the anchored checkpoints.
func Verify(events []store.AuditEvent, checkpoints [][]byte, root dsse.TrustRoot, tenant string) Result {
	return VerifyFrom(events, checkpoints, root, tenant, 0, "")
}

// VerifyFrom is Verify for a trail whose oldest part was deleted under the
// retention rules: the export starts right after the boundary sequence,
// its first event continues the boundary hash, and an anchored checkpoint
// commits to exactly that boundary - so nothing was cut that the
// checkpoints do not account for.
func VerifyFrom(events []store.AuditEvent, checkpoints [][]byte, root dsse.TrustRoot, tenant string, boundary int64, boundaryHash string) Result {
	r := Result{Events: len(events), Checkpoints: len(checkpoints), PrunedThrough: boundary}
	if len(events) > 0 {
		r.LastSeq = events[len(events)-1].Seq
		if events[0].Seq != boundary+1 {
			r.Problem = fmt.Sprintf("the export starts at sequence %d, not %d", events[0].Seq, boundary+1)
			return r
		}
		if boundary > 0 && events[0].PrevHash != boundaryHash {
			r.Problem = fmt.Sprintf("sequence %d does not continue the retention boundary", events[0].Seq)
			return r
		}
	} else {
		r.LastSeq = boundary
	}
	if i := store.VerifyChain(events); i >= 0 {
		r.Problem = fmt.Sprintf("the chain breaks at sequence %d", events[i].Seq)
		return r
	}
	var last int64
	boundaryAnchored := boundary == 0
	for n, raw := range checkpoints {
		c, err := Open(raw, root)
		if err != nil {
			r.Problem = fmt.Sprintf("checkpoint %d: %v", n, err)
			return r
		}
		if c.Tenant != tenant {
			r.Problem = fmt.Sprintf("checkpoint %d belongs to another tenant", n)
			return r
		}
		if c.Seq < last {
			r.Problem = fmt.Sprintf("checkpoint %d goes back from sequence %d to %d", n, last, c.Seq)
			return r
		}
		last = c.Seq
		switch {
		case c.Seq == 0 || c.Seq < boundary:
			// Commits to events that were deleted under retention.
		case c.Seq == boundary:
			if c.Hash != boundaryHash {
				r.Problem = fmt.Sprintf("the retention boundary at sequence %d does not match its checkpoint", boundary)
				return r
			}
			boundaryAnchored = true
		case c.Seq > r.LastSeq:
			r.Problem = fmt.Sprintf("the trail was truncated: a checkpoint commits to sequence %d, the export ends at %d", c.Seq, r.LastSeq)
			return r
		default:
			if got := events[c.Seq-boundary-1].Hash; got != c.Hash {
				r.Problem = fmt.Sprintf("the trail was rewritten: sequence %d does not match its checkpoint", c.Seq)
				return r
			}
		}
	}
	if !boundaryAnchored {
		r.Problem = fmt.Sprintf("events up to sequence %d were deleted without an anchored checkpoint at the boundary", boundary)
		return r
	}
	r.OK = true
	return r
}

// Checkpointer periodically anchors the head of every tenant's chain.
type Checkpointer struct {
	Store  store.Store
	Anchor Anchor
	KeyID  string
	Key    crypto.Signer
	Clock  func() time.Time
}

// Run anchors the current head of one tenant's chain. It returns the
// checkpoint, or nil when the chain is empty.
func (c *Checkpointer) Run(ctx context.Context, tenant string) (*Checkpoint, error) {
	var head *store.AuditEvent
	err := c.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		evs, err := tx.ListAudit(store.AuditQuery{Limit: 1, Descending: true})
		if err != nil {
			return err
		}
		if len(evs) > 0 {
			head = &evs[0]
		}
		return nil
	})
	if err != nil || head == nil {
		return nil, err
	}
	now := time.Now()
	if c.Clock != nil {
		now = c.Clock()
	}
	cp := Checkpoint{Tenant: tenant, Seq: head.Seq, Hash: head.Hash, Time: now.Unix()}
	raw, err := Seal(cp, c.KeyID, c.Key)
	if err != nil {
		return nil, err
	}
	if err := c.Anchor.Append(ctx, tenant, raw); err != nil {
		return nil, err
	}
	return &cp, nil
}

// FileAnchor keeps checkpoints as one JSON line per checkpoint in a
// directory. Point it at storage the database administrators cannot write.
type FileAnchor struct {
	Dir string
	mu  sync.Mutex
}

func (f *FileAnchor) path(tenant string) (string, error) {
	if tenant == "" || tenant != filepath.Base(tenant) || tenant[0] == '.' {
		return "", errors.New("audit: invalid tenant name")
	}
	return filepath.Join(f.Dir, tenant+".checkpoints.jsonl"), nil
}

// Append implements Anchor.
func (f *FileAnchor) Append(_ context.Context, tenant string, envelope []byte) error {
	p, err := f.path(tenant)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(append(append([]byte{}, envelope...), '\n')); err != nil {
		return err
	}
	return file.Sync()
}

// List implements Anchor.
func (f *FileAnchor) List(_ context.Context, tenant string) ([][]byte, error) {
	p, err := f.path(tenant)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out [][]byte
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			out = append(out, append([]byte{}, sc.Bytes()...))
		}
	}
	return out, sc.Err()
}

// MemoryAnchor is an Anchor for tests.
type MemoryAnchor struct {
	mu sync.Mutex
	m  map[string][][]byte
}

// Append implements Anchor.
func (a *MemoryAnchor) Append(_ context.Context, tenant string, envelope []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil {
		a.m = map[string][][]byte{}
	}
	a.m[tenant] = append(a.m[tenant], append([]byte{}, envelope...))
	return nil
}

// List implements Anchor.
func (a *MemoryAnchor) List(_ context.Context, tenant string) ([][]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([][]byte{}, a.m[tenant]...), nil
}
