package store

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/revocation"
)

// Memory is the in-process Store.
type Memory struct {
	mu        sync.Mutex
	docs      map[string]map[string]*Doc // tenant -> kind\x00id
	revisions map[string][]Revision      // tenant\x00env
	approvals map[string][]Approval      // tenant\x00env\x00hash
	revoked   map[string]*revocation.List
	audit     map[string][]AuditEvent
	retention map[string][2]any // tenant -> {through int64, hash string}
	auditIDs  map[string]bool
	outbox    []OutboxItem
	outboxSeq int64
	idem      map[IdemKey]*idemEntry

	*budget.Memory
	replay *grant.MemoryReplay
	Clock  func() time.Time
}

type idemEntry struct {
	bodyHash string
	done     bool
	rec      IdemRecord
}

// NewMemory returns an empty store.
func NewMemory() *Memory {
	return &Memory{
		docs: map[string]map[string]*Doc{}, revisions: map[string][]Revision{}, approvals: map[string][]Approval{},
		revoked: map[string]*revocation.List{}, audit: map[string][]AuditEvent{}, retention: map[string][2]any{}, auditIDs: map[string]bool{}, idem: map[IdemKey]*idemEntry{},
		Memory: budget.NewMemory(), replay: grant.NewMemoryReplay(),
	}
}

func (m *Memory) now() time.Time {
	if m.Clock != nil {
		return m.Clock()
	}
	return time.Now()
}

// Consume implements grant.ReplayStore.
func (m *Memory) Consume(ctx context.Context, key string, maxUses int, expires time.Time) (int, bool, error) {
	return m.replay.Consume(ctx, key, maxUses, expires)
}

// Close implements Store.
func (m *Memory) Close() error { return nil }

type memTx struct {
	m      *Memory
	tenant string
	undo   []func()
}

// Tx implements Store. Transactions are serialised; on error every mutation
// is undone in reverse order.
func (m *Memory) Tx(_ context.Context, tenant string, fn func(Tx) error) error {
	if tenant == "" {
		return ErrTenant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tx := &memTx{m: m, tenant: tenant}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				tx.rollback()
				panic(r)
			}
		}()
		return fn(tx)
	}()
	if err != nil {
		tx.rollback()
	}
	return err
}

func (t *memTx) rollback() {
	for i := len(t.undo) - 1; i >= 0; i-- {
		t.undo[i]()
	}
	t.undo = nil
}

func (t *memTx) Tenant() string { return t.tenant }

func (t *memTx) bucket() map[string]*Doc {
	b := t.m.docs[t.tenant]
	if b == nil {
		b = map[string]*Doc{}
		t.m.docs[t.tenant] = b
	}
	return b
}

func (t *memTx) PutDoc(kind, id string, body any, ifVersion int64) (int64, error) {
	raw, err := marshalBody(body)
	if err != nil {
		return 0, err
	}
	b, key := t.bucket(), kind+"\x00"+id
	cur := b[key]
	switch {
	case ifVersion == MustCreate && cur != nil:
		return 0, ErrConflict
	case ifVersion > 0 && (cur == nil || cur.Version != ifVersion):
		return 0, ErrConflict
	}
	next := &Doc{Kind: kind, ID: id, Version: 1, Body: append(json.RawMessage(nil), raw...), UpdatedAt: t.m.now()}
	if cur != nil {
		next.Version = cur.Version + 1
	}
	b[key] = next
	t.undo = append(t.undo, func() {
		if cur == nil {
			delete(b, key)
		} else {
			b[key] = cur
		}
	})
	return next.Version, nil
}

func (t *memTx) GetDoc(kind, id string, out any) (int64, error) {
	d := t.bucket()[kind+"\x00"+id]
	if d == nil {
		return 0, ErrNotFound
	}
	if out != nil {
		if err := json.Unmarshal(d.Body, out); err != nil {
			return 0, err
		}
	}
	return d.Version, nil
}

func (t *memTx) ListDocs(kind, after string, limit int) ([]Doc, error) {
	var out []Doc
	for _, d := range t.bucket() {
		if d.Kind == kind && d.ID > after {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (t *memTx) DeleteDoc(kind, id string) error {
	b, key := t.bucket(), kind+"\x00"+id
	cur := b[key]
	if cur == nil {
		return ErrNotFound
	}
	delete(b, key)
	t.undo = append(t.undo, func() { b[key] = cur })
	return nil
}

func (t *memTx) InsertRevision(r *Revision) error {
	key := t.tenant + "\x00" + r.Environment
	list := t.m.revisions[key]
	if r.Number == 0 {
		for _, x := range list {
			if x.Number > r.Number {
				r.Number = x.Number
			}
		}
		r.Number++
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = t.m.now()
	}
	r.CreatedAt = r.CreatedAt.UTC().Truncate(time.Microsecond)
	r.Tenant = t.tenant
	for _, x := range list {
		if x.Hash == r.Hash || x.Number == r.Number {
			return ErrConflict
		}
	}
	t.m.revisions[key] = append(list[:len(list):len(list)], *r)
	t.undo = append(t.undo, func() { t.m.revisions[key] = list })
	return nil
}

func (t *memTx) GetRevision(env, hash string) (*Revision, error) {
	for _, x := range t.m.revisions[t.tenant+"\x00"+env] {
		if x.Hash == hash {
			c := x
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (t *memTx) GetRevisionNumber(env string, number int64) (*Revision, error) {
	for _, x := range t.m.revisions[t.tenant+"\x00"+env] {
		if x.Number == number {
			c := x
			return &c, nil
		}
	}
	return nil, ErrNotFound
}

func (t *memTx) ListRevisions(env string, limit int) ([]Revision, error) {
	list := append([]Revision(nil), t.m.revisions[t.tenant+"\x00"+env]...)
	sort.Slice(list, func(i, j int) bool { return list[i].Number > list[j].Number })
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	return list, nil
}

func (t *memTx) InsertApproval(a Approval) error {
	rev, err := t.GetRevision(a.Environment, a.Hash)
	if err != nil {
		return err
	}
	if rev.Author == a.Approver {
		return ErrSelfApproval
	}
	key := t.tenant + "\x00" + a.Environment + "\x00" + a.Hash
	list := t.m.approvals[key]
	for _, x := range list {
		if x.Approver == a.Approver {
			return ErrConflict
		}
	}
	if a.At.IsZero() {
		a.At = t.m.now()
	}
	a.At = a.At.UTC()
	t.m.approvals[key] = append(list[:len(list):len(list)], a)
	t.undo = append(t.undo, func() { t.m.approvals[key] = list })
	return nil
}

func (t *memTx) ListApprovals(env, hash string) ([]Approval, error) {
	return append([]Approval(nil), t.m.approvals[t.tenant+"\x00"+env+"\x00"+hash]...), nil
}

func (t *memTx) revList(env string) *revocation.List {
	key := t.tenant + "\x00" + env
	l := t.m.revoked[key]
	if l == nil {
		l = revocation.NewList()
		t.m.revoked[key] = l
	}
	return l
}

func (t *memTx) AppendRevocation(env string, delta revocation.Set) (revocation.Set, error) {
	key := t.tenant + "\x00" + env
	l := t.revList(env)
	before := l.Snapshot()
	// A delta may ask for a higher epoch (never a lower one): reconciliation
	// has to move past what enforcement points already hold.
	if delta.Epoch <= before.Epoch {
		delta.Epoch = before.Epoch + 1
	}
	l.Merge(delta)
	t.undo = append(t.undo, func() {
		restored := revocation.NewList()
		restored.Merge(before)
		t.m.revoked[key] = restored
	})
	return l.Snapshot(), nil
}

func (t *memTx) Revocations(env string) (revocation.Set, error) {
	return t.revList(env).Snapshot(), nil
}

func (t *memTx) AppendAudit(e *AuditEvent) error {
	list := t.m.audit[t.tenant]
	if e.ID == "" {
		e.ID = grant.NewID()
	}
	idKey := t.tenant + "\x00" + e.ID
	if t.m.auditIDs[idKey] {
		return ErrConflict
	}
	t.m.auditIDs[idKey] = true
	t.undo = append(t.undo, func() { delete(t.m.auditIDs, idKey) })
	e.Tenant = t.tenant
	e.Seq, e.PrevHash = 1, ""
	if r, ok := t.m.retention[t.tenant]; ok {
		e.Seq, e.PrevHash = r[0].(int64)+1, r[1].(string)
	}
	if len(list) > 0 {
		e.Seq, e.PrevHash = list[len(list)-1].Seq+1, list[len(list)-1].Hash
	}
	if e.Time.IsZero() {
		e.Time = t.m.now()
	}
	e.Time = e.Time.UTC().Truncate(time.Microsecond)
	e.Hash = e.ChainHash()
	t.m.audit[t.tenant] = append(list[:len(list):len(list)], *e)
	t.undo = append(t.undo, func() { t.m.audit[t.tenant] = list })
	return nil
}

func (t *memTx) PruneAudit(through int64, hash string, before time.Time) (int, error) {
	list := t.m.audit[t.tenant]
	n := 0
	for n < len(list) && list[n].Seq <= through {
		if !list[n].Time.Before(before) {
			return 0, ErrPruneTooRecent
		}
		n++
	}
	if n == 0 || list[n-1].Seq != through || list[n-1].Hash != hash {
		return 0, ErrConflict
	}
	old, oldRet, had := list, t.m.retention[t.tenant], false
	_, had = t.m.retention[t.tenant]
	t.m.audit[t.tenant] = append([]AuditEvent(nil), list[n:]...)
	t.m.retention[t.tenant] = [2]any{through, hash}
	t.undo = append(t.undo, func() {
		t.m.audit[t.tenant] = old
		if had {
			t.m.retention[t.tenant] = oldRet
		} else {
			delete(t.m.retention, t.tenant)
		}
	})
	return n, nil
}

func (t *memTx) AuditRetention() (int64, string, error) {
	if r, ok := t.m.retention[t.tenant]; ok {
		return r[0].(int64), r[1].(string), nil
	}
	return 0, "", nil
}

func (t *memTx) ListAudit(q AuditQuery) ([]AuditEvent, error) {
	var out []AuditEvent
	all := t.m.audit[t.tenant]
	for i := range all {
		e := all[i]
		if q.Descending {
			e = all[len(all)-1-i]
		}
		if !q.match(&e) {
			continue
		}
		out = append(out, e)
		if q.Limit > 0 && len(out) >= q.Limit {
			break
		}
	}
	return out, nil
}

func (q AuditQuery) match(e *AuditEvent) bool {
	return e.Seq > q.AfterSeq &&
		(q.BeforeSeq <= 0 || e.Seq < q.BeforeSeq) &&
		(q.ActionPrefix == "" || strings.HasPrefix(e.Action, q.ActionPrefix)) &&
		(q.Action == "" || e.Action == q.Action) &&
		(q.Actor == "" || e.Actor == q.Actor) &&
		(q.Resource == "" || e.Resource == q.Resource) &&
		(q.Outcome == "" || e.Outcome == q.Outcome) &&
		(q.Source == "" || e.Source == q.Source) &&
		(q.From.IsZero() || !e.Time.Before(q.From)) &&
		(q.To.IsZero() || e.Time.Before(q.To))
}

func (t *memTx) Enqueue(topic string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	before := t.m.outbox
	t.m.outboxSeq++
	t.m.outbox = append(append([]OutboxItem(nil), before...), OutboxItem{ID: t.m.outboxSeq, Tenant: t.tenant, Topic: topic, Payload: raw})
	t.undo = append(t.undo, func() { t.m.outbox = before })
	return nil
}

// Outbox implements Store.
func (m *Memory) Outbox(_ context.Context, limit int) ([]OutboxItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]OutboxItem(nil), m.outbox...)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// OutboxDone implements Store.
func (m *Memory) OutboxDone(_ context.Context, ids []int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	done := map[int64]bool{}
	for _, id := range ids {
		done[id] = true
	}
	var keep []OutboxItem
	for _, it := range m.outbox {
		if !done[it.ID] {
			keep = append(keep, it)
		}
	}
	m.outbox = keep
	return nil
}

// IdempotencyBegin implements Store.
func (m *Memory) IdempotencyBegin(_ context.Context, k IdemKey, bodyHash string) (IdemState, *IdemRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.idem[k]
	if e == nil {
		m.idem[k] = &idemEntry{bodyHash: bodyHash}
		return IdemNew, nil, nil
	}
	if e.bodyHash != bodyHash {
		return IdemMismatch, nil, nil
	}
	if !e.done {
		return IdemInProgress, nil, nil
	}
	rec := e.rec
	return IdemReplay, &rec, nil
}

// IdempotencyFinish implements Store.
func (m *Memory) IdempotencyFinish(_ context.Context, k IdemKey, rec IdemRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.idem[k]
	if e == nil {
		return ErrNotFound
	}
	e.done, e.rec = true, rec
	return nil
}

// IdempotencyAbort implements Store.
func (m *Memory) IdempotencyAbort(_ context.Context, k IdemKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.idem, k)
	return nil
}

// Backup returns an independent copy of everything durable: documents,
// revisions, approvals, revocations, the audit trail and the outbox.
// Counters and replay records start empty in the copy, which is the worst
// case a restore can produce. It exists to rehearse restores in tests.
func (m *Memory) Backup() *Memory {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := NewMemory()
	for tenant, docs := range m.docs {
		c.docs[tenant] = make(map[string]*Doc, len(docs))
		for k, d := range docs {
			cp := *d
			cp.Body = append(json.RawMessage(nil), d.Body...)
			c.docs[tenant][k] = &cp
		}
	}
	for k, v := range m.revisions {
		c.revisions[k] = append([]Revision(nil), v...)
	}
	for k, v := range m.approvals {
		c.approvals[k] = append([]Approval(nil), v...)
	}
	for k, l := range m.revoked {
		n := revocation.NewList()
		n.Merge(l.Snapshot())
		c.revoked[k] = n
	}
	for k, v := range m.retention {
		c.retention[k] = v
	}
	for k, v := range m.audit {
		c.audit[k] = append([]AuditEvent(nil), v...)
	}
	for k, v := range m.auditIDs {
		c.auditIDs[k] = v
	}
	c.outbox = append([]OutboxItem(nil), m.outbox...)
	c.outboxSeq = m.outboxSeq
	return c
}
