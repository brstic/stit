package lab

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brstic/stit/internal/store"
)

// pgPair is a primary PostgreSQL and a streaming standby of it, two real
// servers with their own data directories.
type pgPair struct {
	t               *testing.T
	bin, dir, user  string
	primary, second int // ports
}

func (p *pgPair) tool(name string, args ...string) error {
	out, err := exec.Command(filepath.Join(p.bin, name), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, out)
	}
	return nil
}

func (p *pgPair) must(name string, args ...string) {
	p.t.Helper()
	if err := p.tool(name, args...); err != nil {
		p.t.Fatal(err)
	}
}

func (p *pgPair) start(data string, port int, extra string) {
	p.t.Helper()
	opts := fmt.Sprintf("-p %d -c listen_addresses=127.0.0.1 -c unix_socket_directories= %s", port, extra)
	p.must("pg_ctl", "-D", filepath.Join(p.dir, data), "-l", filepath.Join(p.dir, data+".log"), "-w", "-o", opts, "start")
}

func (p *pgPair) url(ports ...int) string {
	hosts := make([]string, len(ports))
	for i, n := range ports {
		hosts[i] = fmt.Sprintf("127.0.0.1:%d", n)
	}
	return "postgres://" + p.user + "@" + strings.Join(hosts, ",") + "/postgres?sslmode=disable&connect_timeout=2&target_session_attrs=read-write"
}

func startPair(t *testing.T, synchronous bool) *pgPair {
	t.Helper()
	bin := os.Getenv("STIT_PG_BINDIR")
	if bin == "" {
		t.Skip("set STIT_PG_BINDIR to PostgreSQL's server programs (pg_config --bindir) to run the failover drill")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	p := &pgPair{t: t, bin: bin, dir: t.TempDir(), user: u.Username, primary: freePort(t), second: freePort(t)}
	t.Cleanup(func() {
		for _, d := range []string{"a", "b"} {
			p.tool("pg_ctl", "-D", filepath.Join(p.dir, d), "-m", "immediate", "stop")
		}
	})
	p.must("initdb", "-D", filepath.Join(p.dir, "a"), "-U", p.user, "-A", "trust", "--no-sync")
	extra := "-c wal_level=replica -c max_wal_senders=4"
	p.start("a", p.primary, extra)
	p.must("pg_basebackup", "-h", "127.0.0.1", "-p", fmt.Sprint(p.primary), "-U", p.user, "-D", filepath.Join(p.dir, "b"), "-X", "stream",
		"-R", "-d", fmt.Sprintf("host=127.0.0.1 port=%d user=%s application_name=stit_standby", p.primary, p.user))
	if synchronous {
		// Given on the command line, not in the data directory: the
		// promoted standby must not wait for a standby of its own.
		p.must("pg_ctl", "-D", filepath.Join(p.dir, "a"), "-w", "-m", "fast", "stop")
		p.start("a", p.primary, extra+" -c synchronous_standby_names=stit_standby -c synchronous_commit=on")
	}
	p.start("b", p.second, "-c hot_standby=on")
	if !Wait(20*time.Second, func() bool { return p.replicating() != "" }) {
		t.Fatal("the standby does not replicate")
	}
	if synchronous && !Wait(10*time.Second, func() bool { return p.replicating() == "sync" }) {
		t.Fatalf("the standby is %q, not synchronous", p.replicating())
	}
	return p
}

func (p *pgPair) replicating() string {
	c, err := pgx.Connect(context.Background(), p.url(p.primary))
	if err != nil {
		return ""
	}
	defer c.Close(context.Background())
	var s string
	c.QueryRow(context.Background(), "SELECT sync_state FROM pg_stat_replication WHERE state = 'streaming'").Scan(&s)
	return s
}

// crash ends a server the way a lost machine does.
func (p *pgPair) crash(data string) {
	p.must("pg_ctl", "-D", filepath.Join(p.dir, data), "-m", "immediate", "stop")
}

func (p *pgPair) promote() { p.must("pg_ctl", "-D", filepath.Join(p.dir, "b"), "-w", "promote") }

func (p *pgPair) store() *store.Postgres {
	p.t.Helper()
	st, err := store.OpenPostgres(context.Background(), p.url(p.primary, p.second))
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		p.t.Fatal(err)
	}
	return st
}

// The database is lost under load with a synchronous standby: nothing that
// was confirmed is missing after the standby takes over, the control plane
// finds it without a restart, and running flows never notice. Measured: the
// time from the loss to the first new session (the drill's part of RTO) and
// the confirmed writes lost (RPO).
func TestDatabaseFailoverLosesNothingConfirmed(t *testing.T) {
	p := startPair(t, true)
	l, _ := startWith(t, Options{Store: p.store()}, 1)
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	running, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := l.Dial(0, "orders-broker", running)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	doomed, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var confirmed []string
	var refused atomic.Int64
	var lost atomic.Bool
	var firstAfter time.Time
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				after := lost.Load()
				s, err := l.Open("oto", "orders-broker", "incident")
				if err != nil {
					refused.Add(1)
					time.Sleep(50 * time.Millisecond)
					continue
				}
				mu.Lock()
				confirmed = append(confirmed, s.ID)
				if after && firstAfter.IsZero() {
					firstAfter = time.Now()
				}
				mu.Unlock()
			}
		}()
	}
	time.Sleep(time.Second)
	// The last thing confirmed before the loss is a revocation.
	if r := l.H.Do("oto", "POST", "/v1/sessions/"+doomed.ID+"/revoke", map[string]string{"reason": "just before the loss"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	at := time.Now()
	p.crash("a")
	lost.Store(true)
	mu.Lock()
	before := len(confirmed)
	mu.Unlock()
	if err := echo(flow, "while the database is gone"); err != nil {
		t.Fatalf("a running flow ended with the database: %v", err)
	}
	p.promote()
	if !Wait(60*time.Second, func() bool { mu.Lock(); defer mu.Unlock(); return !firstAfter.IsZero() }) {
		t.Fatal("no session after the standby took over")
	}
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()

	c, err := pgx.Connect(context.Background(), p.url(p.second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	missing := 0
	for _, id := range confirmed {
		var n int
		if err := c.QueryRow(context.Background(), "SELECT count(*) FROM documents WHERE kind = 'session' AND id LIKE '%' || $1", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			missing++
		}
	}
	if missing > 0 {
		t.Errorf("%d of %d confirmed sessions are missing after the failover", missing, len(confirmed))
	}
	if before < 20 || len(confirmed) == before {
		t.Fatalf("%d sessions before and %d after say nothing", before, len(confirmed)-before)
	}
	// What was revoked stays revoked, the trail is whole, and nobody has to
	// reconcile: nothing is behind.
	if !Wait(10*time.Second, func() bool {
		_, err := l.Dial(0, "orders-broker", doomed)
		_, reason := refusal(err)
		return reason == "grant_revoked"
	}) {
		t.Error("the last revocation before the loss is gone")
	}
	if r := l.H.Do("ana", "GET", "/v1/audit/verify", nil); r.Status != 200 || r.Body["result"].(map[string]any)["ok"] != true {
		t.Errorf("trail after the failover: %d %s", r.Status, r.Raw)
	}
	if r := l.H.Do("oto", "GET", "/v1/recovery", nil); r.Body["consistent"] != true {
		t.Errorf("recovery state: %s", r.Raw)
	}
	if err := echo(flow, "afterwards"); err != nil {
		t.Errorf("a running flow was cut: %v", err)
	}
	t.Logf("database lost with %d sessions confirmed: %d lost; first new session after %v; %d requests refused meanwhile",
		before, missing, firstAfter.Sub(at).Round(time.Millisecond), refused.Load())
}

// With an asynchronous standby confirmed writes can be lost. Then the
// enforcement points know more than the database, and the control plane
// says so and issues nothing until an operator has reconciled.
func TestDatabaseFailoverThatLostWritesIsNoticed(t *testing.T) {
	p := startPair(t, false)
	l, _ := startWith(t, Options{Store: p.store()}, 1)
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	s, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // replicated
	p.must("pg_ctl", "-D", filepath.Join(p.dir, "b"), "-w", "-m", "fast", "stop")
	if r := l.H.Do("oto", "POST", "/v1/sessions/"+s.ID+"/revoke", map[string]string{"reason": "never replicated"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	revoked := func() bool {
		_, err := l.Dial(0, "orders-broker", s)
		_, reason := refusal(err)
		return reason == "grant_revoked"
	}
	if !Wait(10*time.Second, revoked) {
		t.Fatal("the revocation did not reach the connector")
	}
	p.crash("a")
	p.start("b", p.second, "-c hot_standby=on")
	p.promote()
	if !Wait(30*time.Second, func() bool {
		r := l.H.Do("oto", "GET", "/v1/recovery", nil)
		return r.Status == 200 && r.Body["consistent"] == false
	}) {
		t.Fatal("the control plane did not notice that the database is behind")
	}
	if !revoked() {
		t.Fatal("the connector forgot the revocation")
	}
	if n, err := l.Open("oto", "orders-broker", "incident"); err == nil || n.Result.Code() != "state_inconsistent" {
		t.Fatalf("a session from a database that is behind: %d %s", n.Result.Status, n.Result.Raw)
	}
	if r := l.H.Do("oto", "POST", "/v1/recovery/reconcile", map[string]string{"reason": "failover with lost writes"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("reconcile: %d %s", r.Status, r.Raw)
	}
	if !Wait(20*time.Second, func() bool {
		n, err := l.Open("oto", "orders-broker", "incident")
		if err != nil {
			return false
		}
		c, err := l.Dial(0, "orders-broker", n)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}) {
		t.Fatal("no access after the reconciliation")
	}
	if !revoked() {
		t.Fatal("the lost revocation came back to life after the reconciliation")
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}
