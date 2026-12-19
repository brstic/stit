package store

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// These tests talk to PostgreSQL directly to prove the properties that only
// the database can guarantee.

func pg(t *testing.T) *Postgres {
	url := os.Getenv("STIT_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("STIT_TEST_DATABASE_URL not set")
	}
	return openPG(t, url)
}

// A query that forgets its tenant filter still sees only its own tenant.
func TestRowLevelSecurity(t *testing.T) {
	p := pg(t)
	a, b := uniq("tenant-a"), uniq("tenant-b")
	for _, tenant := range []string{a, b} {
		if err := p.Tx(ctx, tenant, func(tx Tx) error {
			tx.PutDoc("secret", "doc", map[string]string{"owner": tenant}, MustCreate)
			tx.InsertRevision(&Revision{Environment: "production", Hash: "h", Source: "s", Author: "x"})
			return tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Action: "a", Outcome: "ok"})
		}); err != nil {
			t.Fatal(err)
		}
	}
	err := p.begin(ctx, a, func(tx pgx.Tx) error {
		for _, table := range []string{"documents", "policy_revisions", "audit_events", "audit_heads", "tenants"} {
			col := "tenant_id"
			if table == "tenants" {
				col = "id"
			}
			var foreign int
			if err := tx.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE "+col+" <> $1", a).Scan(&foreign); err != nil {
				return err
			}
			if foreign != 0 {
				t.Errorf("%s: %d rows of other tenants visible without a tenant filter", table, foreign)
			}
			var own int
			tx.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&own)
			if own == 0 {
				t.Errorf("%s: own rows not visible", table)
			}
		}
		// Writing a row for another tenant is refused by the policy.
		sp, _ := tx.Begin(ctx)
		_, werr := sp.Exec(ctx, `INSERT INTO documents (tenant_id, kind, id, version, body, updated_at) VALUES ($1, 'secret', 'planted', 1, '{}', now())`, b)
		sp.Rollback(ctx)
		if werr == nil || !strings.Contains(werr.Error(), "row-level security") {
			t.Errorf("cross-tenant insert: %v", werr)
		}
		// Updating across the boundary silently touches nothing.
		tag, _ := tx.Exec(ctx, `UPDATE documents SET body = '{"owner":"attacker"}' WHERE tenant_id = $1`, b)
		if tag.RowsAffected() != 0 {
			t.Errorf("cross-tenant update touched %d rows", tag.RowsAffected())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Tx(ctx, b, func(tx Tx) error {
		var v map[string]string
		if _, err := tx.GetDoc("secret", "doc", &v); err != nil || v["owner"] != b {
			t.Fatalf("tenant b's document was changed: %v %v", v, err)
		}
		if _, err := tx.GetDoc("secret", "planted", nil); !errors.Is(err, ErrNotFound) {
			t.Fatal("planted document exists")
		}
		return nil
	})
}

// The tenant setting is transaction local: a pooled connection never carries
// one tenant's context into the next transaction.
func TestTenantContextDoesNotLeakThroughPool(t *testing.T) {
	p := pg(t)
	a := uniq("tenant-a")
	p.Tx(ctx, a, func(tx Tx) error {
		_, err := tx.PutDoc("secret", "doc", map[string]string{"owner": a}, MustCreate)
		return err
	})
	// Reuse connections many times; none may still have the setting or role.
	for i := 0; i < 20; i++ {
		conn, err := p.pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var setting, role string
		conn.QueryRow(ctx, `SELECT COALESCE(current_setting('stit.tenant', true), ''), current_user`).Scan(&setting, &role)
		conn.Release()
		if setting != "" {
			t.Fatalf("connection kept tenant context %q after its transaction", setting)
		}
		if role == "stit_app" && p.AppRole == "stit_app" {
			// Only a problem when the login role is a different one.
			var session string
			c2, _ := p.pool.Acquire(ctx)
			c2.QueryRow(ctx, `SELECT session_user`).Scan(&session)
			c2.Release()
			if session != "stit_app" {
				t.Fatalf("connection kept the application role after its transaction")
			}
		}
	}
	// Without a tenant bound, the application role sees nothing at all.
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL ROLE stit_app"); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM documents`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("%d documents visible without a tenant", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Audit events, revisions and approvals cannot be rewritten, even by the
// application role that wrote them.
func TestAppendOnly(t *testing.T) {
	p := pg(t)
	tenant := uniq("t")
	p.Tx(ctx, tenant, func(tx Tx) error {
		tx.InsertRevision(&Revision{Environment: "production", Hash: "h", Source: "s", Author: "mila"})
		tx.InsertApproval(Approval{Environment: "production", Hash: "h", Approver: "ana", Role: "security-reviewer"})
		tx.AppendRevocation("production", revocationSet("s1"))
		return tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Action: "a", Outcome: "ok"})
	})
	for _, stmt := range []string{
		`UPDATE audit_events SET actor = 'nobody' WHERE tenant_id = $1`,
		`DELETE FROM audit_events WHERE tenant_id = $1`,
		`UPDATE policy_revisions SET source = 'changed' WHERE tenant_id = $1`,
		`DELETE FROM policy_revisions WHERE tenant_id = $1`,
		`UPDATE approvals SET approver = 'mila' WHERE tenant_id = $1`,
		`DELETE FROM revocations WHERE tenant_id = $1`,
	} {
		err := p.begin(ctx, tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt, tenant)
			return err
		})
		if err == nil {
			t.Errorf("%s: succeeded", stmt)
		}
	}
	// The two person rule holds even for a direct insert that bypasses the Go code.
	err := p.begin(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO approvals (tenant_id, environment, hash, approver, role, at) VALUES ($1, 'production', 'h', 'mila', 'security-reviewer', now())`, tenant)
		return err
	})
	if !errors.Is(mapErr(err), ErrSelfApproval) {
		t.Errorf("direct self approval: %v", err)
	}
}

// Retention deletes only behind a recorded boundary and only events older
// than 30 days - enforced by the database, whatever the Go code passes.
func TestAuditDeletionRulesInTheDatabase(t *testing.T) {
	p := pg(t)
	tenant := uniq("t")
	var last AuditEvent
	p.Tx(ctx, tenant, func(tx Tx) error {
		for i := 0; i < 3; i++ {
			last = AuditEvent{ID: uniq("e"), Source: "control", Action: "a", Outcome: "ok"}
			if err := tx.AppendAudit(&last); err != nil {
				return err
			}
		}
		return nil
	})
	// The Go side is told that everything is old enough; the database
	// still keeps events younger than 30 days.
	err := p.Tx(ctx, tenant, func(tx Tx) error {
		_, err := tx.PruneAudit(last.Seq, last.Hash, time.Now().Add(time.Hour))
		return err
	})
	if !errors.Is(err, ErrPruneTooRecent) {
		t.Fatalf("young events were deleted: %v", err)
	}
	// A raw delete without a recorded boundary is refused too.
	err = p.begin(ctx, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE tenant_id = $1`, tenant)
		return err
	})
	if err == nil {
		t.Fatal("a raw delete succeeded")
	}
	// Nothing was lost.
	p.Tx(ctx, tenant, func(tx Tx) error {
		evs, _ := tx.ListAudit(AuditQuery{})
		if len(evs) != 3 {
			t.Fatalf("%d events left", len(evs))
		}
		return nil
	})
}
