package sqlproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
)

type source struct {
	cur   atomic.Pointer[enforce.Active]
	lease atomic.Bool
}

func (s *source) Current() *enforce.Active  { return s.cur.Load() }
func (s *source) Revoked() *revocation.List { return revocation.NewList() }
func (s *source) LeaseValid() bool          { return s.lease.Load() }

// set activates the example policy with the given sql rule on orders-db.
func (s *source) set(t *testing.T, rule string) {
	t.Helper()
	const at = "  limits: {maxFlowsPerSession: 4, idleTimeoutSeconds: 300, connectTimeoutSeconds: 5}\n"
	src := string(examples.Workshop("target"))
	if rule != "" {
		if !strings.Contains(src, at) {
			t.Fatal("the example changed: no place for the sql rule")
		}
		src = strings.Replace(src, at, at+"  sql: "+rule+"\n", 1)
	}
	f, err := enforce.NewFixed("workshop", "production", []byte(src), budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s.cur.Store(f.Current())
}

type lab struct {
	src    *source
	proxy  *Proxy
	dsn    string // through the proxy
	direct string
	table  string
	events func() []audit.Event
}

const reading = "{groups: [read], maxRows: 100, maxRowsPerConnection: 250, maxBytesPerConnection: 1000000, statementTimeoutSeconds: 2}"

func start(t *testing.T, rule string, clientTLS *tls.Config) *lab {
	t.Helper()
	direct := os.Getenv("STIT_TEST_SQL_URL")
	if direct == "" {
		t.Skip("set STIT_TEST_SQL_URL to a PostgreSQL URL over TCP, e.g. postgres://127.0.0.1:5432/stit_test?sslmode=disable")
	}
	u, err := url.Parse(direct)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	admin, err := pgx.Connect(ctx, direct)
	if err != nil {
		t.Fatal(err)
	}
	table := "sqlproxy_" + randomHex(4)
	exec := func(sql string) {
		if _, err := admin.Exec(ctx, sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec("CREATE TABLE " + table + " (id int primary key, note text)")
	exec("INSERT INTO " + table + " SELECT g, 'row ' || g FROM generate_series(1, 1000) g")
	// What a careless administrator leaves behind: a function that writes.
	exec("CREATE FUNCTION " + table + "_wipe() RETURNS int LANGUAGE plpgsql AS 'BEGIN DELETE FROM " + table + "; RETURN 1; END'")
	t.Cleanup(func() {
		admin.Exec(context.Background(), "DROP FUNCTION "+table+"_wipe()")
		admin.Exec(context.Background(), "DROP TABLE "+table)
		admin.Close(context.Background())
	})

	src := &source{}
	src.lease.Store(true)
	src.set(t, rule)
	var mu sync.Mutex
	var evs []audit.Event
	p := &Proxy{Source: src, Events: func(e audit.Event) { mu.Lock(); evs = append(evs, e); mu.Unlock() }}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- p.Serve(pctx, ln, Database{Service: "orders-db", Upstream: u.Host, ClientTLS: clientTLS})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
	})
	through := *u
	through.Host = ln.Addr().String()
	return &lab{src: src, proxy: p, dsn: through.String(), direct: direct, table: table, events: func() []audit.Event {
		mu.Lock()
		defer mu.Unlock()
		return append([]audit.Event(nil), evs...)
	}}
}

func (l *lab) connect(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(t.Context(), l.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

func code(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		if strings.HasPrefix(pe.Detail, "sql_") {
			return pe.Detail
		}
		return pe.Code
	}
	return fmt.Sprint(err)
}

func (l *lab) rows(t *testing.T) int {
	t.Helper()
	c, err := pgx.Connect(t.Context(), l.direct)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(t.Context())
	var n int
	if err := c.QueryRow(t.Context(), "SELECT count(*) FROM "+l.table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestReadingSessionReadsAndNothingElse(t *testing.T) {
	l := start(t, reading, nil)
	ctx := t.Context()
	for _, mode := range []pgx.QueryExecMode{pgx.QueryExecModeCacheStatement, pgx.QueryExecModeExec, pgx.QueryExecModeSimpleProtocol} {
		c := l.connect(t)
		var note string
		if err := c.QueryRow(ctx, "SELECT note FROM "+l.table+" WHERE id = $1", mode, 7).Scan(&note); err != nil || note != "row 7" {
			t.Fatalf("%v: read: %q %v", mode, note, err)
		}
		if _, err := c.Exec(ctx, "DELETE FROM "+l.table+" WHERE id = $1", mode, 7); code(err) != ReasonGroup {
			t.Fatalf("%v: delete: %v", mode, err)
		}
		if _, err := c.Exec(ctx, "SELECT set_config('default_transaction_read_only', 'off', false)", mode); code(err) != ReasonFunction {
			t.Fatalf("%v: set_config: %v", mode, err)
		}
		// The writing function looks like a read to any parser; the
		// database itself, told to only read, stops it.
		if _, err := c.Exec(ctx, "SELECT "+l.table+"_wipe()", mode); code(err) != "25006" {
			t.Fatalf("%v: writing function: %v", mode, err)
		}
		// The connection goes on.
		if err := c.QueryRow(ctx, "SELECT count(*) FROM "+l.table, mode).Scan(new(int)); err != nil {
			t.Fatalf("%v: after refusals: %v", mode, err)
		}
	}
	// Several statements in one message: all or none.
	c := l.connect(t)
	if _, err := c.PgConn().Exec(ctx, "SELECT 1; DELETE FROM "+l.table).ReadAll(); code(err) != ReasonGroup {
		t.Fatalf("mixed: %v", err)
	}
	// Inside a transaction a refusal is an error like any other: the
	// transaction is aborted and can be rolled back.
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE "+l.table+" SET note = ''"); code(err) != ReasonGroup {
		t.Fatalf("update: %v", err)
	}
	if _, err := tx.Exec(ctx, "SELECT 1"); code(err) != "25P02" {
		t.Fatalf("after a refusal in a transaction: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Pipelined: answers stay in order.
	b := &pgx.Batch{}
	b.Queue("SELECT 1")
	b.Queue("SELECT 2")
	res := c.SendBatch(ctx, b)
	for want := 1; want <= 2; want++ {
		var got int
		if err := res.QueryRow().Scan(&got); err != nil || got != want {
			t.Fatalf("batch: %d %v", got, err)
		}
	}
	res.Close()
	if n := l.rows(t); n != 1000 {
		t.Fatalf("%d rows left of 1000", n)
	}
	// Refusals are events without the statement's text or values.
	seen := 0
	for _, e := range l.events() {
		if e.Type == "sql.refused" {
			seen++
			if s := fmt.Sprint(e); strings.Contains(s, l.table) || strings.Contains(strings.ToLower(s), "delete") {
				t.Fatalf("an event carries the statement: %s", s)
			}
		}
	}
	if seen < 8 {
		t.Fatalf("%d refusals recorded", seen)
	}
}

func TestVolumeIsBounded(t *testing.T) {
	l := start(t, reading, nil)
	ctx := t.Context()
	read := func(c *pgx.Conn, sql string) (int, error) {
		rows, err := c.Query(ctx, sql)
		if err != nil {
			return 0, err
		}
		n := 0
		for rows.Next() {
			n++
		}
		return n, rows.Err()
	}
	c := l.connect(t)
	if n, err := read(c, "SELECT * FROM "+l.table+" LIMIT 100"); n != 100 || err != nil {
		t.Fatalf("at the limit: %d %v", n, err)
	}
	// A long result is cut at the limit and is an error, not a short
	// answer. The table is multiplied so that the cancel arrives in time.
	n, err := read(c, "SELECT a.id, repeat('x', 200) FROM "+l.table+" a, "+l.table+" b, "+l.table+" c")
	if n > 100 || code(err) != ReasonRows {
		t.Fatalf("over the limit: %d rows, %v", n, err)
	}
	if err := c.QueryRow(ctx, "SELECT 1").Scan(new(int)); err != nil {
		t.Fatalf("after a cut result: %v", err)
	}
	// In slices through a cursor the connection's own limit ends it.
	c = l.connect(t)
	if _, err := c.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "DECLARE all_rows CURSOR FOR SELECT * FROM "+l.table); err != nil {
		t.Fatal(err)
	}
	total := 0
	for err = nil; err == nil && total < 1000; {
		n, err = read(c, "FETCH 50 FROM all_rows")
		total += n
	}
	if total > 250 || code(err) != ReasonConnection {
		t.Fatalf("in slices: %d rows, %v", total, err)
	}
	// COPY is counted too.
	c = l.connect(t)
	if _, err := c.PgConn().CopyTo(ctx, new(strings.Builder), "COPY (SELECT a.id FROM "+l.table+" a, "+l.table+" b, "+l.table+" c) TO STDOUT"); code(err) != ReasonRows {
		t.Fatalf("copy: %v", err)
	}
	// And time.
	c = l.connect(t)
	began := time.Now()
	if _, err := c.Exec(ctx, "SELECT count(*) FROM "+l.table+" a, "+l.table+" b, "+l.table+" c, "+l.table+" d"); code(err) != "57014" {
		t.Fatalf("a long statement: %v", err)
	}
	if d := time.Since(began); d > 5*time.Second {
		t.Fatalf("stopped only after %v", d)
	}
}

func TestSessionsLiveUnderTheirRule(t *testing.T) {
	l := start(t, reading, nil)
	ctx := t.Context()
	ends := func(c *pgx.Conn, want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			_, err := c.Exec(ctx, "SELECT 1")
			if err != nil {
				if !c.IsClosed() {
					// The refusal of a statement under a changed rule may
					// come just before the end of the connection.
					time.Sleep(700 * time.Millisecond)
				}
				if _, err := c.Exec(ctx, "SELECT 1"); err == nil {
					t.Fatalf("the connection goes on after: %v", err)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the connection outlived its rule (%s)", want)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	c := l.connect(t)
	l.src.set(t, strings.Replace(reading, "maxRows: 100", "maxRows: 50", 1))
	ends(c, ReasonPolicy)

	// The same rule in a new revision changes nothing for the connection.
	c = l.connect(t)
	l.src.set(t, strings.Replace(reading, "maxRows: 100", "maxRows: 50", 1))
	time.Sleep(1200 * time.Millisecond)
	if _, err := c.Exec(ctx, "SELECT 1"); err != nil {
		t.Fatalf("an unchanged rule ended the connection: %v", err)
	}
	// orders-db is critical: no lease, no session.
	l.src.lease.Store(false)
	ends(c, ReasonNoRule)
	if _, err := pgx.Connect(ctx, l.dsn); err == nil || !strings.Contains(err.Error(), "critical") {
		t.Fatalf("connected without a lease: %v", err)
	}
	l.src.lease.Store(true)
	l.src.set(t, "")
	if _, err := pgx.Connect(ctx, l.dsn); err == nil || !strings.Contains(err.Error(), "no sql rule") {
		t.Fatalf("connected without a rule: %v", err)
	}
}

func TestWritingRuleAndConnectionStart(t *testing.T) {
	l := start(t, "{groups: [read, write], maxRows: 5000, maxRowsPerConnection: 5000, maxBytesPerConnection: 1000000, statementTimeoutSeconds: 5}", nil)
	ctx := t.Context()
	c := l.connect(t)
	if tag, err := c.Exec(ctx, "DELETE FROM "+l.table+" WHERE id <= $1", 10); err != nil || tag.RowsAffected() != 10 {
		t.Fatalf("write: %v %v", tag, err)
	}
	if n, err := c.CopyFrom(ctx, pgx.Identifier{l.table}, []string{"id", "note"}, pgx.CopyFromRows([][]any{{1, "a"}, {2, "b"}})); err != nil || n != 2 {
		t.Fatalf("copy in: %d %v", n, err)
	}
	if _, err := c.Exec(ctx, "DROP TABLE "+l.table); code(err) != ReasonGroup {
		t.Fatalf("drop: %v", err)
	}
	for k, v := range map[string]string{"options": "-c statement_timeout=0", "replication": "database", "statement_timeout": "0", "client_encoding": "SJIS"} {
		cfg, err := pgx.ParseConfig(l.dsn)
		if err != nil {
			t.Fatal(err)
		}
		cfg.RuntimeParams[k] = v
		if _, err := pgx.ConnectConfig(ctx, cfg); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("connected with %s=%s: %v", k, v, err)
		}
	}
	// The client's own cancel reaches the database.
	began := time.Now()
	raw := c.PgConn()
	go func() { time.Sleep(300 * time.Millisecond); raw.CancelRequest(context.Background()) }()
	if _, err := raw.Exec(ctx, "SELECT count(*) FROM "+l.table+" a, "+l.table+" b, "+l.table+" c").ReadAll(); code(err) != "57014" || time.Since(began) > 4*time.Second {
		t.Fatalf("cancel: %v after %v", err, time.Since(began))
	}
}

func TestClientTLS(t *testing.T) {
	ca, err := identity.NewCA("stit.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.Issue(identity.Gateway("stit.test", "workshop", "production", "sql-1"), time.Hour, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	l := start(t, reading, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf.TLS}})
	cfg, err := pgx.ParseConfig(l.dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLSConfig = &tls.Config{RootCAs: ca.Pool(), ServerName: "127.0.0.1"}
	c, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, ok := c.PgConn().Conn().(*tls.Conn); !ok {
		t.Fatal("the connection is not encrypted")
	}
	if err := c.QueryRow(t.Context(), "SELECT 1").Scan(new(int)); err != nil {
		t.Fatal(err)
	}
}

// The client people use: psql connects and its descriptions work under a
// reading rule.
func TestPsqlWorksUnderAReadingRule(t *testing.T) {
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql is not installed")
	}
	l := start(t, "{groups: [read], maxRows: 5000, maxRowsPerConnection: 20000, maxBytesPerConnection: 10000000, statementTimeoutSeconds: 10}", nil)
	runOn := func(dsn, sql string) (string, error) {
		out, err := exec.Command(psql, "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", sql, dsn).CombinedOutput()
		return string(out), err
	}
	run := func(sql string) (string, error) { return runOn(l.dsn, sql) }
	compared := 0
	for _, meta := range []string{`\d ` + l.table, `\dt+`, `\l`, `\du`, `\df ` + l.table + `*`, `\dn+`, `\copy ` + l.table + ` to /dev/null`} {
		// An older psql cannot describe a newer server; what works
		// directly must work through the proxy, with the same answer.
		direct, err := runOn(l.direct, meta)
		if err != nil {
			t.Logf("%s does not work without the proxy either: %s", meta, direct)
			continue
		}
		compared++
		if out, err := run(meta); err != nil || out != direct {
			t.Errorf("%s: %v %s, directly %s", meta, err, out, direct)
		}
	}
	if compared < 4 {
		t.Fatalf("only %d descriptions could be compared", compared)
	}
	if out, err := run("SELECT note FROM " + l.table + " WHERE id = 3"); err != nil || strings.TrimSpace(out) != "row 3" {
		t.Errorf("select: %v %s", err, out)
	}
	if out, err := run("DROP TABLE " + l.table); err == nil || !strings.Contains(out, "STIT: ddl statements are not allowed here") {
		t.Errorf("drop: %v %s", err, out)
	}
}
