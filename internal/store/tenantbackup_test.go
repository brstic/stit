package store

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The backup of one organisation holds nothing of another, and an
// installation of its own can be made from it.
func TestBackupOfOneOrganisation(t *testing.T) {
	bin := os.Getenv("STIT_PG_BINDIR")
	if bin == "" {
		t.Skip("set STIT_PG_BINDIR to PostgreSQL's programs (pg_config --bindir)")
	}
	base := os.Getenv("STIT_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("STIT_TEST_DATABASE_URL not set")
	}
	open := func() *Postgres {
		p, drop, err := TempDatabase(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(drop)
		return p
	}
	script := func(p *Postgres, args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{"../../scripts/tenant-backup.sh"}, args...)...)
		cmd.Env = append(os.Environ(), "PG_BINDIR="+bin, "STIT_DATABASE_URL="+p.pool.Config().ConnString())
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	from := open()
	for _, tenant := range []string{"alpha", "bravo"} {
		for i := range 3 {
			if err := from.Tx(ctx, tenant, func(tx Tx) error {
				if _, err := tx.PutDoc("session", "s-"+string(rune('0'+i)), map[string]string{"of": "secret-of-" + tenant, "text": "it's \\ \n čuvano"}, MustCreate); err != nil {
					return err
				}
				return tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Action: "a", Resource: "secret-of-" + tenant, Outcome: "ok"})
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	file := filepath.Join(t.TempDir(), "alpha.sql")
	if out, err := script(from, "dump", "alpha", file); err != nil {
		t.Fatalf("dump: %v %s", err, out)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "secret-of-alpha") || strings.Contains(string(raw), "bravo") {
		t.Fatalf("the backup of alpha:\n%s", raw)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Errorf("the backup has mode %o", st.Mode().Perm())
	}
	if out, err := script(from, "dump", "charlie", file+"-c"); err == nil {
		t.Errorf("an organisation that does not exist was backed up: %s", out)
	}
	if out, err := script(from, "dump", "alpha -c row_security=off", file+"-d"); err == nil {
		t.Errorf("not a name: %s", out)
	}

	to := open()
	if out, err := script(to, "restore", "alpha", file); err != nil {
		t.Fatalf("restore: %v %s", err, out)
	}
	if out, err := script(to, "restore", "alpha", file); err == nil {
		t.Errorf("restored over an organisation: %s", out)
	}
	if err := to.Tx(ctx, "alpha", func(tx Tx) error {
		var v map[string]string
		if _, err := tx.GetDoc("session", "s-2", &v); err != nil || v["text"] != "it's \\ \n čuvano" {
			t.Errorf("a document: %v %v", v, err)
		}
		// The restored trail goes on where it was.
		if err := tx.AppendAudit(&AuditEvent{ID: uniq("e"), Source: "control", Action: "b", Outcome: "ok"}); err != nil {
			return err
		}
		events, err := tx.ListAudit(AuditQuery{Limit: 100})
		if err != nil {
			return err
		}
		if len(events) != 4 || VerifyChain(events) != -1 {
			t.Errorf("%d events, broken at %d", len(events), VerifyChain(events))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
