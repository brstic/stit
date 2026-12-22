// Package store is the persistence layer of the control plane.
//
// Two implementations exist: Memory (tests, the single binary lab) and
// Postgres (production). Both pass the same conformance suite. The interface
// is transactional on purpose: a configuration change, its audit record and
// its outbox message are written in one transaction or not at all, so there
// is never a change without a record or a record without a change.
//
// Every row belongs to an organisation. In PostgreSQL that is enforced twice:
// by the queries and by row level security bound to a per-transaction
// setting, so a query that forgot its WHERE clause still cannot cross the
// boundary.
package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/revocation"
)

var (
	ErrNotFound = errors.New("store: not found")
	// ErrConflict is a failed optimistic check or a uniqueness violation.
	ErrConflict = errors.New("store: conflict")
	// ErrBusy means that no connection became free in time. The connections
	// kept for urgent work are not given to anybody else.
	ErrBusy = errors.New("store: busy")
	// ErrSelfApproval is returned when the author of a revision tries to
	// approve it.
	ErrSelfApproval = errors.New("store: the author of a revision cannot approve it")
	ErrTenant       = errors.New("store: tenant is required")
)

// Version expectations for PutDoc.
const (
	AnyVersion = -1 // overwrite whatever is there
	MustCreate = 0  // the document must not exist yet
)

// Doc is a versioned JSON document.
type Doc struct {
	Kind      string          `json:"kind"`
	ID        string          `json:"id"`
	Version   int64           `json:"version"`
	Body      json.RawMessage `json:"body"`
	UpdatedAt time.Time       `json:"updatedAt"`
}

// Revision is an immutable policy revision.
type Revision struct {
	Tenant      string          `json:"tenant"`
	Environment string          `json:"environment"`
	Number      int64           `json:"number"`
	Hash        string          `json:"hash"`
	Source      string          `json:"source"`
	Author      string          `json:"author"`
	Summary     string          `json:"summary,omitempty"`
	Issues      json.RawMessage `json:"issues,omitempty"`
	CreatedAt   time.Time       `json:"createdAt"`
}

// Approval is one reviewer's approval of exactly one revision hash.
type Approval struct {
	Environment string    `json:"environment"`
	Hash        string    `json:"hash"`
	Approver    string    `json:"approver"`
	Role        string    `json:"role"`
	Comment     string    `json:"comment,omitempty"`
	At          time.Time `json:"at"`
}

// AuditEvent is one entry of the tamper evident audit log. Events of a tenant
// form a hash chain with gap free sequence numbers.
type AuditEvent struct {
	Tenant    string          `json:"tenant"`
	Seq       int64           `json:"seq"`
	ID        string          `json:"id"`
	Time      time.Time       `json:"time"`
	Source    string          `json:"source"`
	SourceSeq int64           `json:"sourceSeq,omitempty"`
	Actor     string          `json:"actor,omitempty"`
	Action    string          `json:"action"`
	Resource  string          `json:"resource,omitempty"`
	Outcome   string          `json:"outcome"`
	Reason    string          `json:"reason,omitempty"`
	TraceID   string          `json:"traceId,omitempty"`
	Detail    json.RawMessage `json:"detail,omitempty"`
	PrevHash  string          `json:"prevHash"`
	Hash      string          `json:"hash"`
}

// ChainHash computes the hash of an event given its predecessor's hash. It
// covers every field except Hash itself.
func (e *AuditEvent) ChainHash() string {
	detail := any(nil)
	if len(e.Detail) > 0 {
		var v any
		if err := json.Unmarshal(e.Detail, &v); err == nil {
			detail = v
		} else {
			detail = string(e.Detail)
		}
	}
	detailJSON, _ := json.Marshal(detail)
	body := map[string]any{
		"tenant": e.Tenant, "seq": e.Seq, "id": e.ID, "time": e.Time.UTC().UnixMicro(),
		"source": e.Source, "sourceSeq": e.SourceSeq, "actor": e.Actor, "action": e.Action,
		"resource": e.Resource, "outcome": e.Outcome, "reason": e.Reason, "traceId": e.TraceID,
		"detail": string(detailJSON), "prevHash": e.PrevHash,
	}
	b, err := canon.Marshal(body)
	if err != nil {
		// Only strings and integers are used above; this cannot fail.
		panic("store: audit canonicalisation: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyChain checks sequence continuity and hashes of consecutive events and
// returns the index of the first broken event, or -1.
func VerifyChain(events []AuditEvent) int {
	for i := range events {
		e := &events[i]
		if e.Hash != e.ChainHash() {
			return i
		}
		if i > 0 && (e.Seq != events[i-1].Seq+1 || e.PrevHash != events[i-1].Hash) {
			return i
		}
	}
	return -1
}

// AuditQuery filters ListAudit. Zero values do not filter.
type AuditQuery struct {
	AfterSeq int64
	Limit    int
	Action   string
	Actor    string
	Resource string
	Outcome  string
	Source   string
	From, To time.Time
	// BeforeSeq, when positive, only returns events with a lower sequence.
	BeforeSeq int64
	// Descending returns the newest events first.
	Descending bool
	// ActionPrefix matches every action that starts with it.
	ActionPrefix string
}

// OutboxItem is a message waiting to be delivered to another system.
type OutboxItem struct {
	ID      int64           `json:"id"`
	Tenant  string          `json:"tenant"`
	Topic   string          `json:"topic"`
	Payload json.RawMessage `json:"payload"`
}

// IdemKey identifies an idempotent request: the key is bound to the tenant,
// the subject and the method, exactly as the API contract says.
type IdemKey struct {
	Tenant  string
	Subject string
	Method  string
	Key     string
}

// IdemState is the result of IdempotencyBegin.
type IdemState int

const (
	IdemNew        IdemState = iota // first time: proceed, then call Finish
	IdemReplay                      // finished before with the same body: return the stored response
	IdemInProgress                  // same body, still running
	IdemMismatch                    // same key, different body: 409
)

// IdemRecord is a stored response.
type IdemRecord struct {
	Status   int
	Response []byte
}

// Tx is a transaction scoped to one tenant.
type Tx interface {
	Tenant() string

	PutDoc(kind, id string, body any, ifVersion int64) (int64, error)
	GetDoc(kind, id string, out any) (int64, error)
	ListDocs(kind, after string, limit int) ([]Doc, error)
	DeleteDoc(kind, id string) error

	InsertRevision(r *Revision) error
	GetRevision(env, hash string) (*Revision, error)
	GetRevisionNumber(env string, number int64) (*Revision, error)
	ListRevisions(env string, limit int) ([]Revision, error)
	InsertApproval(a Approval) error
	ListApprovals(env, hash string) ([]Approval, error)

	// AppendRevocation adds delta under a new epoch and returns the full set.
	AppendRevocation(env string, delta revocation.Set) (revocation.Set, error)
	Revocations(env string) (revocation.Set, error)

	// AppendAudit assigns Seq, PrevHash and Hash.
	AppendAudit(e *AuditEvent) error
	ListAudit(q AuditQuery) ([]AuditEvent, error)
	// PruneAudit deletes the events up to and including sequence through,
	// all of which must be older than before, and records the boundary
	// (through and the hash of that event). The caller must hold an
	// anchored checkpoint for exactly that sequence: verification starts
	// from it.
	PruneAudit(through int64, hash string, before time.Time) (int, error)
	// AuditRetention returns the last recorded boundary (0 when nothing was
	// ever pruned).
	AuditRetention() (through int64, hash string, err error)
	Enqueue(topic string, payload any) error
}

// ErrPruneTooRecent refuses to prune an event that is not old enough.
var ErrPruneTooRecent = errors.New("store: an event to prune is not older than the retention period")

// Store is the complete persistence interface.
type Store interface {
	// Tx runs fn in a transaction for tenant. Returning an error rolls
	// everything back.
	Tx(ctx context.Context, tenant string, fn func(Tx) error) error

	Outbox(ctx context.Context, limit int) ([]OutboxItem, error)
	OutboxDone(ctx context.Context, ids []int64) error

	IdempotencyBegin(ctx context.Context, k IdemKey, bodyHash string) (IdemState, *IdemRecord, error)
	IdempotencyFinish(ctx context.Context, k IdemKey, rec IdemRecord) error
	// IdempotencyAbort forgets a key whose request had no definite outcome,
	// so a retry runs again.
	IdempotencyAbort(ctx context.Context, k IdemKey) error

	budget.Ledger
	grant.ReplayStore

	Close() error
}

func marshalBody(body any) (json.RawMessage, error) {
	if raw, ok := body.(json.RawMessage); ok {
		return raw, nil
	}
	return json.Marshal(body)
}

type urgentKey struct{}

// Urgent marks work that must get through when everything else is waiting:
// revocations, stopping a release, recovery.
// It may use the connections other work is kept away from (KeepForUrgent).
func Urgent(ctx context.Context) context.Context {
	return context.WithValue(ctx, urgentKey{}, true)
}

type reportKey struct{}

// Report marks the exchange with the enforcement points. It carries the
// effect of revocations and so may use connections ordinary work may not, but
// it also carries whatever amount of events they have: the last connection
// stays for Urgent work.
func Report(ctx context.Context) context.Context {
	return context.WithValue(ctx, reportKey{}, true)
}

// IsReport reports whether ctx was marked by Report.
func IsReport(ctx context.Context) bool {
	v, _ := ctx.Value(reportKey{}).(bool)
	return v
}

// IsUrgent reports whether ctx was marked by Urgent.
func IsUrgent(ctx context.Context) bool {
	v, _ := ctx.Value(urgentKey{}).(bool)
	return v
}

type organisationKey struct{}

// For marks work as done for an organisation, for the parts of the store that
// have no tenant of their own to go by (budgets, single use): it waits for a
// connection in that organisation's turn.
func For(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, organisationKey{}, tenant)
}

func organisation(ctx context.Context) string {
	v, _ := ctx.Value(organisationKey{}).(string)
	return v
}
