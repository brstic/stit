package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/brstic/stit/internal/grant"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/turns"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Postgres is the production Store.
type Postgres struct {
	pool *pgxpool.Pool
	// AppRole is the unprivileged role every transaction switches to. Leave
	// it empty when the connection already logs in as that role.
	AppRole string
	Clock   func() time.Time
	// ordinary has one place per connection that ordinary work may use at a
	// time, shared one per connection that it and Report work may use
	// together. Nil sets no bound.
	ordinary, shared *turns.Queue
}

// busyAfter is how long ordinary work waits for a connection.
const busyAfter = 5 * time.Second

// KeepForUrgent keeps a quarter of the connections from ordinary work and
// returns how many. Call it before the store is used. With four connections or
// more at least two are kept, and one of them also from Report work, so that a
// flood of events cannot hold up a revocation. A pool of one connection has
// nothing to keep.
func (p *Postgres) KeepForUrgent() int {
	size := int(p.pool.Config().MaxConns)
	if size < 2 {
		return 0
	}
	keep := max(size/4, 1)
	if size >= 4 {
		keep = max(keep, 2)
		p.shared = turns.New(size - 1)
	}
	p.ordinary = turns.New(size - keep)
	return keep
}

// slot waits until ctx's work may take a connection and returns the function
// that gives the place back. Those who wait are served one organisation after
// the other: the requests of one do not keep the others from the database.
func (p *Postgres) slot(ctx context.Context) (func(), error) {
	var gates []*turns.Queue
	switch {
	case IsUrgent(ctx):
	case IsReport(ctx):
		gates = []*turns.Queue{p.shared}
	default:
		gates = []*turns.Queue{p.ordinary, p.shared}
	}
	var held []func()
	release := func() {
		for _, give := range held {
			give()
		}
	}
	until := time.Now().Add(busyAfter)
	for _, g := range gates {
		if g == nil {
			continue
		}
		give := g.Take(ctx, organisation(ctx), time.Until(until))
		if give == nil {
			release()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, ErrBusy
		}
		held = append(held, give)
	}
	return release, nil
}

// OpenPostgres connects and verifies the connection.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool, AppRole: "stit_app"}, nil
}

// Close implements Store.
func (p *Postgres) Close() error { p.pool.Close(); return nil }

// Pool exposes the connection pool to tests that verify isolation directly.
func (p *Postgres) Pool() *pgxpool.Pool { return p.pool }

func (p *Postgres) now() time.Time {
	if p.Clock != nil {
		return p.Clock()
	}
	return time.Now()
}

// Migrate applies pending migrations. It must run as the schema owner.
func (p *Postgres) Migrate(ctx context.Context) error {
	if _, err := p.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		sql, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
			// Serialise concurrent migrators.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7817345)`); err != nil {
				return err
			}
			var done bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name = $1)`, name).Scan(&done); err != nil || done {
				return err
			}
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("migration %s: %w", name, err)
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, name)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrNotFound
		case "ST001":
			return ErrSelfApproval
		case "ST003":
			return ErrPruneTooRecent
		}
	}
	return err
}

type pgTx struct {
	ctx    context.Context
	tx     pgx.Tx
	tenant string
	p      *Postgres
}

// begin starts a transaction as the application role with the tenant bound.
// Both settings are transaction local, so a pooled connection carries no
// tenant context into its next use.
func (p *Postgres) begin(ctx context.Context, tenant string, fn func(pgx.Tx) error) error {
	done, err := p.slot(For(ctx, tenant))
	if err != nil {
		return err
	}
	defer done()
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if p.AppRole != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{p.AppRole}.Sanitize()); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('stit.tenant', $1, true)`, tenant); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Tx implements Store.
func (p *Postgres) Tx(ctx context.Context, tenant string, fn func(Tx) error) error {
	if tenant == "" {
		return ErrTenant
	}
	return p.begin(ctx, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenants (id) VALUES ($1) ON CONFLICT DO NOTHING`, tenant); err != nil {
			return err
		}
		return fn(&pgTx{ctx: ctx, tx: tx, tenant: tenant, p: p})
	})
}

func (t *pgTx) Tenant() string { return t.tenant }

func (t *pgTx) PutDoc(kind, id string, body any, ifVersion int64) (int64, error) {
	raw, err := marshalBody(body)
	if err != nil {
		return 0, err
	}
	now := t.p.now()
	var v int64
	switch {
	case ifVersion == MustCreate:
		err = t.tx.QueryRow(t.ctx, `INSERT INTO documents (tenant_id, kind, id, version, body, updated_at) VALUES ($1,$2,$3,1,$4,$5)
			ON CONFLICT DO NOTHING RETURNING version`, t.tenant, kind, id, raw, now).Scan(&v)
	case ifVersion > 0:
		err = t.tx.QueryRow(t.ctx, `UPDATE documents SET version = version + 1, body = $4, updated_at = $5
			WHERE tenant_id = $1 AND kind = $2 AND id = $3 AND version = $6 RETURNING version`, t.tenant, kind, id, raw, now, ifVersion).Scan(&v)
	default:
		err = t.tx.QueryRow(t.ctx, `INSERT INTO documents (tenant_id, kind, id, version, body, updated_at) VALUES ($1,$2,$3,1,$4,$5)
			ON CONFLICT (tenant_id, kind, id) DO UPDATE SET version = documents.version + 1, body = EXCLUDED.body, updated_at = EXCLUDED.updated_at
			RETURNING version`, t.tenant, kind, id, raw, now).Scan(&v)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrConflict
	}
	return v, mapErr(err)
}

func (t *pgTx) GetDoc(kind, id string, out any) (int64, error) {
	var v int64
	var body []byte
	if err := t.tx.QueryRow(t.ctx, `SELECT version, body FROM documents WHERE tenant_id = $1 AND kind = $2 AND id = $3`, t.tenant, kind, id).Scan(&v, &body); err != nil {
		return 0, mapErr(err)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return 0, err
		}
	}
	return v, nil
}

func (t *pgTx) ListDocs(kind, after string, limit int) ([]Doc, error) {
	if limit <= 0 {
		limit = 100000
	}
	rows, err := t.tx.Query(t.ctx, `SELECT id, version, body, updated_at FROM documents
		WHERE tenant_id = $1 AND kind = $2 AND id > $3 ORDER BY id COLLATE "C" LIMIT $4`, t.tenant, kind, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Doc
	for rows.Next() {
		d := Doc{Kind: kind}
		var body []byte
		if err := rows.Scan(&d.ID, &d.Version, &body, &d.UpdatedAt); err != nil {
			return nil, err
		}
		d.Body = body
		out = append(out, d)
	}
	return out, rows.Err()
}

func (t *pgTx) DeleteDoc(kind, id string) error {
	tag, err := t.tx.Exec(t.ctx, `DELETE FROM documents WHERE tenant_id = $1 AND kind = $2 AND id = $3`, t.tenant, kind, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *pgTx) InsertRevision(r *Revision) error {
	if _, err := t.tx.Exec(t.ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "rev:"+t.tenant+"/"+r.Environment); err != nil {
		return err
	}
	if r.Number == 0 {
		if err := t.tx.QueryRow(t.ctx, `SELECT COALESCE(MAX(number), 0) + 1 FROM policy_revisions WHERE tenant_id = $1 AND environment = $2`, t.tenant, r.Environment).Scan(&r.Number); err != nil {
			return err
		}
	}
	issues := r.Issues
	if len(issues) == 0 {
		issues = json.RawMessage("[]")
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = t.p.now()
	}
	r.CreatedAt = r.CreatedAt.UTC().Truncate(time.Microsecond)
	r.Tenant = t.tenant
	// A savepoint keeps the transaction usable when the insert is refused.
	return t.guard(func() error {
		_, err := t.tx.Exec(t.ctx, `INSERT INTO policy_revisions (tenant_id, environment, number, hash, source, author, summary, issues, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.tenant, r.Environment, r.Number, r.Hash, r.Source, r.Author, r.Summary, issues, r.CreatedAt)
		return err
	})
}

// guard runs fn inside a savepoint so that an expected failure (a uniqueness
// conflict, a trigger refusal) rolls back only fn and leaves the surrounding
// transaction alive, matching the behaviour of the in-memory store.
func (t *pgTx) guard(fn func() error) error {
	sp, err := t.tx.Begin(t.ctx)
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		sp.Rollback(t.ctx)
		return mapErr(err)
	}
	return sp.Commit(t.ctx)
}

const revisionCols = `tenant_id, environment, number, hash, source, author, summary, issues, created_at`

func scanRevision(row pgx.Row) (*Revision, error) {
	var r Revision
	var issues []byte
	if err := row.Scan(&r.Tenant, &r.Environment, &r.Number, &r.Hash, &r.Source, &r.Author, &r.Summary, &issues, &r.CreatedAt); err != nil {
		return nil, mapErr(err)
	}
	r.Issues = issues
	r.CreatedAt = r.CreatedAt.UTC()
	return &r, nil
}

func (t *pgTx) GetRevision(env, hash string) (*Revision, error) {
	return scanRevision(t.tx.QueryRow(t.ctx, `SELECT `+revisionCols+` FROM policy_revisions WHERE tenant_id = $1 AND environment = $2 AND hash = $3`, t.tenant, env, hash))
}

func (t *pgTx) GetRevisionNumber(env string, number int64) (*Revision, error) {
	return scanRevision(t.tx.QueryRow(t.ctx, `SELECT `+revisionCols+` FROM policy_revisions WHERE tenant_id = $1 AND environment = $2 AND number = $3`, t.tenant, env, number))
}

func (t *pgTx) ListRevisions(env string, limit int) ([]Revision, error) {
	if limit <= 0 {
		limit = 100000
	}
	rows, err := t.tx.Query(t.ctx, `SELECT `+revisionCols+` FROM policy_revisions WHERE tenant_id = $1 AND environment = $2 ORDER BY number DESC LIMIT $3`, t.tenant, env, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Revision
	for rows.Next() {
		r, err := scanRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (t *pgTx) InsertApproval(a Approval) error {
	if a.At.IsZero() {
		a.At = t.p.now()
	}
	return t.guard(func() error {
		_, err := t.tx.Exec(t.ctx, `INSERT INTO approvals (tenant_id, environment, hash, approver, role, comment, at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			t.tenant, a.Environment, a.Hash, a.Approver, a.Role, a.Comment, a.At)
		return err
	})
}

func (t *pgTx) ListApprovals(env, hash string) ([]Approval, error) {
	rows, err := t.tx.Query(t.ctx, `SELECT environment, hash, approver, role, comment, at FROM approvals WHERE tenant_id = $1 AND environment = $2 AND hash = $3 ORDER BY at, approver`, t.tenant, env, hash)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		var a Approval
		if err := rows.Scan(&a.Environment, &a.Hash, &a.Approver, &a.Role, &a.Comment, &a.At); err != nil {
			return nil, err
		}
		a.At = a.At.UTC()
		out = append(out, a)
	}
	return out, rows.Err()
}

func (t *pgTx) AppendRevocation(env string, delta revocation.Set) (revocation.Set, error) {
	var epoch int64
	err := t.tx.QueryRow(t.ctx, `INSERT INTO revocation_epochs (tenant_id, environment, epoch) VALUES ($1,$2,GREATEST(1,$3::bigint))
		ON CONFLICT (tenant_id, environment) DO UPDATE SET epoch = GREATEST(revocation_epochs.epoch + 1, $3::bigint) RETURNING epoch`, t.tenant, env, delta.Epoch).Scan(&epoch)
	if err != nil {
		return revocation.Set{}, mapErr(err)
	}
	add := func(kind, value string, cutoff int64) error {
		_, err := t.tx.Exec(t.ctx, `INSERT INTO revocations (tenant_id, environment, kind, value, cutoff, epoch) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (tenant_id, environment, kind, value) DO UPDATE SET cutoff = GREATEST(revocations.cutoff, EXCLUDED.cutoff)`,
			t.tenant, env, kind, value, cutoff, epoch)
		return err
	}
	for _, g := range delta.Grants {
		if err := add("grant", g, 0); err != nil {
			return revocation.Set{}, err
		}
	}
	for _, s := range delta.Sessions {
		if err := add("session", s, 0); err != nil {
			return revocation.Set{}, err
		}
	}
	for _, k := range delta.Keys {
		if err := add("key", k, 0); err != nil {
			return revocation.Set{}, err
		}
	}
	for s, cutoff := range delta.Subjects {
		if err := add("subject", s, cutoff); err != nil {
			return revocation.Set{}, err
		}
	}
	for w, cutoff := range delta.Workloads {
		if err := add("workload", w, cutoff); err != nil {
			return revocation.Set{}, err
		}
	}
	return t.Revocations(env)
}

func (t *pgTx) Revocations(env string) (revocation.Set, error) {
	var set revocation.Set
	err := t.tx.QueryRow(t.ctx, `SELECT epoch FROM revocation_epochs WHERE tenant_id = $1 AND environment = $2`, t.tenant, env).Scan(&set.Epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	rows, err := t.tx.Query(t.ctx, `SELECT kind, value, cutoff FROM revocations WHERE tenant_id = $1 AND environment = $2 ORDER BY kind, value COLLATE "C"`, t.tenant, env)
	if err != nil {
		return set, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, value string
		var cutoff int64
		if err := rows.Scan(&kind, &value, &cutoff); err != nil {
			return set, err
		}
		switch kind {
		case "grant":
			set.Grants = append(set.Grants, value)
		case "session":
			set.Sessions = append(set.Sessions, value)
		case "key":
			set.Keys = append(set.Keys, value)
		case "subject":
			if set.Subjects == nil {
				set.Subjects = map[string]int64{}
			}
			set.Subjects[value] = cutoff
		case "workload":
			if set.Workloads == nil {
				set.Workloads = map[string]int64{}
			}
			set.Workloads[value] = cutoff
		}
	}
	return set, rows.Err()
}

func (t *pgTx) AppendAudit(e *AuditEvent) error {
	// Locking the head row serialises appends per tenant, which is what makes
	// the sequence gap free.
	if _, err := t.tx.Exec(t.ctx, `INSERT INTO audit_heads (tenant_id, seq, hash) VALUES ($1, 0, '') ON CONFLICT DO NOTHING`, t.tenant); err != nil {
		return err
	}
	var seq int64
	var prev string
	if err := t.tx.QueryRow(t.ctx, `SELECT seq, hash FROM audit_heads WHERE tenant_id = $1 FOR UPDATE`, t.tenant).Scan(&seq, &prev); err != nil {
		return err
	}
	if e.ID == "" {
		e.ID = grant.NewID()
	}
	e.Tenant, e.Seq, e.PrevHash = t.tenant, seq+1, prev
	if e.Time.IsZero() {
		e.Time = t.p.now()
	}
	e.Time = e.Time.UTC().Truncate(time.Microsecond)
	e.Hash = e.ChainHash()
	var detail any
	if len(e.Detail) > 0 {
		detail = []byte(e.Detail)
	}
	err := t.guard(func() error {
		_, err := t.tx.Exec(t.ctx, `INSERT INTO audit_events (tenant_id, seq, id, time, source, source_seq, actor, action, resource, outcome, reason, trace_id, detail, prev_hash, hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			e.Tenant, e.Seq, e.ID, e.Time, e.Source, e.SourceSeq, e.Actor, e.Action, e.Resource, e.Outcome, e.Reason, e.TraceID, detail, e.PrevHash, e.Hash)
		return err
	})
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(t.ctx, `UPDATE audit_heads SET seq = $2, hash = $3 WHERE tenant_id = $1`, t.tenant, e.Seq, e.Hash)
	return err
}

func (t *pgTx) PruneAudit(through int64, hash string, before time.Time) (int, error) {
	var n int64
	err := t.guard(func() error {
		var got string
		var at time.Time
		if err := t.tx.QueryRow(t.ctx, `SELECT hash, time FROM audit_events WHERE tenant_id = $1 AND seq = $2`, t.tenant, through).Scan(&got, &at); err != nil {
			return err
		}
		if got != hash {
			return ErrConflict
		}
		var young bool
		if err := t.tx.QueryRow(t.ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = $1 AND seq <= $2 AND time >= $3)`, t.tenant, through, before.UTC()).Scan(&young); err != nil {
			return err
		}
		if young {
			return ErrPruneTooRecent
		}
		if _, err := t.tx.Exec(t.ctx, `INSERT INTO audit_retention (tenant_id, through_seq, hash) VALUES ($1, $2, $3)`, t.tenant, through, hash); err != nil {
			return err
		}
		tag, err := t.tx.Exec(t.ctx, `DELETE FROM audit_events WHERE tenant_id = $1 AND seq <= $2`, t.tenant, through)
		n = tag.RowsAffected()
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, ErrNotFound) {
		return 0, ErrConflict
	}
	return int(n), err
}

func (t *pgTx) AuditRetention() (int64, string, error) {
	var through int64
	var hash string
	err := t.tx.QueryRow(t.ctx, `SELECT through_seq, hash FROM audit_retention WHERE tenant_id = $1 ORDER BY through_seq DESC LIMIT 1`, t.tenant).Scan(&through, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", nil
	}
	return through, hash, err
}

func (t *pgTx) ListAudit(q AuditQuery) ([]AuditEvent, error) {
	where := []string{"tenant_id = $1", "seq > $2"}
	args := []any{t.tenant, q.AfterSeq}
	add := func(col string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(col, len(args)))
	}
	if q.Action != "" {
		add("action = $%d", q.Action)
	}
	if q.Actor != "" {
		add("actor = $%d", q.Actor)
	}
	if q.Resource != "" {
		add("resource = $%d", q.Resource)
	}
	if q.Outcome != "" {
		add("outcome = $%d", q.Outcome)
	}
	if q.Source != "" {
		add("source = $%d", q.Source)
	}
	if q.BeforeSeq > 0 {
		add("seq < $%d", q.BeforeSeq)
	}
	if q.ActionPrefix != "" {
		add("starts_with(action, $%d)", q.ActionPrefix)
	}
	if !q.From.IsZero() {
		add("time >= $%d", q.From)
	}
	if !q.To.IsZero() {
		add("time < $%d", q.To)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100000
	}
	args = append(args, limit)
	order := "seq"
	if q.Descending {
		order = "seq DESC"
	}
	rows, err := t.tx.Query(t.ctx, `SELECT tenant_id, seq, id, time, source, source_seq, actor, action, resource, outcome, reason, trace_id, detail, prev_hash, hash
		FROM audit_events WHERE `+strings.Join(where, " AND ")+fmt.Sprintf(" ORDER BY %s LIMIT $%d", order, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var detail []byte
		if err := rows.Scan(&e.Tenant, &e.Seq, &e.ID, &e.Time, &e.Source, &e.SourceSeq, &e.Actor, &e.Action, &e.Resource, &e.Outcome, &e.Reason, &e.TraceID, &detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.Time = e.Time.UTC()
		e.Detail = detail
		out = append(out, e)
	}
	return out, rows.Err()
}

func (t *pgTx) Enqueue(topic string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(t.ctx, `INSERT INTO outbox (tenant_id, topic, payload) VALUES ($1,$2,$3)`, t.tenant, topic, raw)
	return err
}

// Outbox implements Store.
func (p *Postgres) Outbox(ctx context.Context, limit int) ([]OutboxItem, error) {
	if limit <= 0 {
		limit = 1000
	}
	done, err := p.slot(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	rows, err := p.pool.Query(ctx, `SELECT id, tenant_id, topic, payload FROM stit_outbox_pending($1)`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxItem
	for rows.Next() {
		var it OutboxItem
		var payload []byte
		if err := rows.Scan(&it.ID, &it.Tenant, &it.Topic, &payload); err != nil {
			return nil, err
		}
		it.Payload = payload
		out = append(out, it)
	}
	return out, rows.Err()
}

// OutboxDone implements Store.
func (p *Postgres) OutboxDone(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	done, err := p.slot(ctx)
	if err != nil {
		return err
	}
	defer done()
	_, err = p.pool.Exec(ctx, `SELECT stit_outbox_done($1)`, ids)
	return err
}

// IdempotencyBegin implements Store.
func (p *Postgres) IdempotencyBegin(ctx context.Context, k IdemKey, bodyHash string) (IdemState, *IdemRecord, error) {
	state := IdemNew
	var rec *IdemRecord
	err := p.begin(ctx, k.Tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenants (id) VALUES ($1) ON CONFLICT DO NOTHING`, k.Tenant); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO idempotency_keys (tenant_id, subject, method, key, body_hash) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
			k.Tenant, k.Subject, k.Method, k.Key, bodyHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var hash string
		var done bool
		var status int
		var resp []byte
		if err := tx.QueryRow(ctx, `SELECT body_hash, done, status, response FROM idempotency_keys WHERE tenant_id = $1 AND subject = $2 AND method = $3 AND key = $4`,
			k.Tenant, k.Subject, k.Method, k.Key).Scan(&hash, &done, &status, &resp); err != nil {
			return err
		}
		switch {
		case hash != bodyHash:
			state = IdemMismatch
		case !done:
			state = IdemInProgress
		default:
			state, rec = IdemReplay, &IdemRecord{Status: status, Response: resp}
		}
		return nil
	})
	return state, rec, err
}

// IdempotencyFinish implements Store.
func (p *Postgres) IdempotencyFinish(ctx context.Context, k IdemKey, rec IdemRecord) error {
	return p.begin(ctx, k.Tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE idempotency_keys SET done = true, status = $5, response = $6 WHERE tenant_id = $1 AND subject = $2 AND method = $3 AND key = $4`,
			k.Tenant, k.Subject, k.Method, k.Key, rec.Status, rec.Response)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// Reserve implements budget.Ledger with one transaction: every key is
// incremented only if it stays within its limit, and the first key without
// room aborts the whole reservation.
func (p *Postgres) Reserve(ctx context.Context, now time.Time, rs []budget.Reservation) (budget.Result, error) {
	norm, err := budget.Normalize(rs)
	if err != nil {
		return budget.Result{}, err
	}
	res := budget.Result{OK: true}
	errExceeded := errors.New("exceeded")
	done, err := p.slot(ctx)
	if err != nil {
		return budget.Result{}, err
	}
	defer done()
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		for _, r := range norm {
			start := budget.WindowStart(now, r.Window)
			var used int64
			err := pgx.ErrNoRows
			if r.Cost <= r.Limit {
				err = tx.QueryRow(ctx, `INSERT INTO budget_windows (key, window_ns, window_start, used) VALUES ($1,$2,$3,$4)
					ON CONFLICT (key, window_ns, window_start) DO UPDATE SET used = budget_windows.used + EXCLUDED.used
					WHERE budget_windows.used + EXCLUDED.used <= $5 RETURNING used`,
					r.Key, int64(r.Window), start.UnixNano(), r.Cost, r.Limit).Scan(&used)
			}
			if errors.Is(err, pgx.ErrNoRows) {
				res = budget.Result{Exceeded: r.Key, RetryAfter: start.Add(r.Window).Sub(now)}
				return errExceeded
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, errExceeded) {
		return res, nil
	}
	if err != nil {
		return budget.Result{}, err
	}
	return res, nil
}

// Usage implements budget.Ledger.
func (p *Postgres) Usage(ctx context.Context, now time.Time, key string, window time.Duration) (int64, error) {
	var used int64
	done, err := p.slot(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	err = p.pool.QueryRow(ctx, `SELECT used FROM budget_windows WHERE key = $1 AND window_ns = $2 AND window_start = $3`,
		key, int64(window), budget.WindowStart(now, window).UnixNano()).Scan(&used)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return used, err
}

// Consume implements grant.ReplayStore. The limit stored by the first use
// wins, so a later caller cannot raise it.
func (p *Postgres) Consume(ctx context.Context, key string, maxUses int, expires time.Time) (int, bool, error) {
	if maxUses < 1 {
		return 0, false, nil
	}
	var uses int
	done, err := p.slot(ctx)
	if err != nil {
		return 0, false, err
	}
	defer done()
	err = p.pool.QueryRow(ctx, `INSERT INTO replay_uses (key, uses, max_uses, expires_at) VALUES ($1, 1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET uses = replay_uses.uses + 1 WHERE replay_uses.uses < replay_uses.max_uses
		RETURNING uses`, key, maxUses, expires).Scan(&uses)
	if errors.Is(err, pgx.ErrNoRows) {
		return maxUses, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uses, true, nil
}

// Sweep removes expired single-use records and old budget windows.
func (p *Postgres) Sweep(ctx context.Context) error {
	now := p.now()
	done, err := p.slot(ctx)
	if err != nil {
		return err
	}
	defer done()
	if _, err := p.pool.Exec(ctx, `DELETE FROM replay_uses WHERE expires_at < $1`, now); err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `DELETE FROM budget_windows WHERE window_start + 2 * window_ns < $1`, now.UnixNano())
	return err
}

// IdempotencyAbort implements Store.
func (p *Postgres) IdempotencyAbort(ctx context.Context, k IdemKey) error {
	return p.begin(ctx, k.Tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM idempotency_keys WHERE tenant_id = $1 AND subject = $2 AND method = $3 AND key = $4 AND NOT done`,
			k.Tenant, k.Subject, k.Method, k.Key)
		return err
	})
}
