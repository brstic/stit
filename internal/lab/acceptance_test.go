package lab

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/lease"
	"github.com/brstic/stit/internal/pathprobe"
	"github.com/brstic/stit/internal/relay"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/tunnel"
)

// startWith is start with lab options.
func startWith(t *testing.T, o Options, connectors int) (*Lab, []*Proc) {
	t.Helper()
	if _, err := Bin("stit-connector"); err != nil {
		t.Skip(err)
	}
	o.Dir = t.TempDir()
	l, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	var procs []*Proc
	for i := 0; i < connectors; i++ {
		p, err := l.StartConnector("connector-"+strconv.Itoa(i+1), ConnectorOptions{})
		if err != nil {
			t.Fatal(err)
		}
		procs = append(procs, p)
		dumpOnFailure(t, p)
	}
	if connectors > 0 {
		if err := l.WaitAvailable("orders-db", connectors, 15*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	return l, procs
}

func dumpOnFailure(t *testing.T, p *Proc) {
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		if log, err := os.ReadFile(p.Log); err == nil {
			if len(log) > 5000 {
				log = log[len(log)-5000:]
			}
			t.Logf("%s log:\n%s", p.Name, log)
		}
	})
}

// echo writes msg on c and expects it back.
func echo(c *tunnel.Conn, msg string) error {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != msg {
		return errors.New("echo mismatch: " + string(buf))
	}
	return nil
}

// ended waits until the flow is closed from the far side and returns how
// long that took. ok is false when it was still open at the timeout.
func ended(c *tunnel.Conn, timeout time.Duration) (time.Duration, bool) {
	start := time.Now()
	c.SetReadDeadline(start.Add(timeout))
	buf := make([]byte, 1)
	_, err := c.Read(buf)
	var ne interface{ Timeout() bool }
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		return time.Since(start), false
	}
	return time.Since(start), true
}

// refusal extracts the status and reason of a refused dial.
func refusal(err error) (int, string) {
	var r *tunnel.Refused
	if errors.As(err, &r) {
		return r.Status, r.Reason
	}
	return 0, ""
}

func total(l *Lab) int64 {
	var n int64
	for _, d := range l.Dests {
		n += d.Accepted.Load()
	}
	return n
}

// T01: without a verified identity, with a wrong certificate, or from
// another organisation, nothing reaches the private service. The proof is
// the connection counter at the destination itself.
func TestT01NoIdentityNoConnection(t *testing.T) {
	l, procs := startWith(t, Options{}, 1)
	ctx := context.Background()
	d := l.Dialer(0)
	attacker := ed25519.NewKeyFromSeed(make([]byte, 32))
	audience := "connector:" + Site
	issuer := func(key ed25519.PrivateKey, clock func() time.Time) *grant.Issuer {
		return &grant.Issuer{ID: l.H.Server.Config.Issuer, KeyID: l.H.Server.Keys.Grant.ID, Key: key, Clock: clock}
	}
	claims := func(tenant string, key ed25519.PrivateKey) grant.Claims {
		return grant.Claims{Audience: audience, Tenant: tenant, Environment: Environment, Subject: "mila", Service: "orders-db", Operation: "connect",
			PolicyRevision: 1, Confirm: grant.Confirm{JKT: jose.NewJWK(key.Public().(ed25519.PublicKey)).Thumbprint()}, MaxUses: 4, Session: "ses-forged", Policy: "dba-orders-db", Critical: true}
	}
	type attempt struct {
		name string
		dial func() error
	}
	refused := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: a flow was opened", name)
			return
		}
		status, reason := refusal(err)
		t.Logf("%-52s -> %d %s", name, status, reason)
	}

	// A real session of a real user, to steal from.
	real, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}

	attempts := []attempt{
		{"no grant at all", func() error {
			_, err := d.Dial(ctx, "orders-db", "", audience, attacker)
			return err
		}},
		{"garbage in place of a grant", func() error {
			_, err := d.Dial(ctx, "orders-db", "eyJhbGciOiJub25lIn0.e30.", audience, attacker)
			return err
		}},
		{"grant signed by the attacker under the issuer's key id", func() error {
			g, _, _ := issuer(attacker, nil).Issue(claims(Tenant, attacker), time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, audience, attacker)
			return err
		}},
		{"stolen grant without the device key", func() error {
			_, err := d.Dial(ctx, "orders-db", real.Grant, audience, attacker)
			return err
		}},
		{"stolen grant for another service", func() error {
			_, err := d.Dial(ctx, "admin-ssh", real.Grant, audience, real.Key)
			return err
		}},
		{"genuine grant that has expired", func() error {
			past := func() time.Time { return time.Now().Add(-2 * time.Hour) }
			g, _, _ := issuer(l.H.Server.Keys.Grant.Private, past).Issue(claims(Tenant, attacker), time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, audience, attacker)
			return err
		}},
		{"genuine grant of another organisation", func() error {
			g, _, _ := issuer(l.H.Server.Keys.Grant.Private, nil).Issue(claims("rival", attacker), time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, audience, attacker)
			return err
		}},
		{"genuine grant for another environment", func() error {
			c := claims(Tenant, attacker)
			c.Environment = "staging"
			g, _, _ := issuer(l.H.Server.Keys.Grant.Private, nil).Issue(c, time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, audience, attacker)
			return err
		}},
		{"genuine grant addressed to another site", func() error {
			c := claims(Tenant, attacker)
			c.Audience = "connector:elsewhere"
			g, _, _ := issuer(l.H.Server.Keys.Grant.Private, nil).Issue(c, time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, c.Audience, attacker)
			return err
		}},
		{"genuine grant for an operation, used as a connection", func() error {
			c := claims(Tenant, attacker)
			c.Operation = "order.read"
			g, _, _ := issuer(l.H.Server.Keys.Grant.Private, nil).Issue(c, time.Minute)
			_, err := d.Dial(ctx, "orders-db", g, audience, attacker)
			return err
		}},
	}
	for _, a := range attempts {
		refused(a.name, a.dial())
	}

	// People the policy does not let in get no grant to begin with.
	for _, c := range []struct{ user, service, purpose, code string }{
		{"oto", "orders-db", "maintenance", ""},    // not a DBA
		{"kosta", "orders-db", "maintenance", ""},  // contractor, password only, no device
		{"mila", "orders-db", "curiosity", ""},     // purpose not allowed
		{"rival", "orders-db", "maintenance", ""},  // another organisation
		{"nobody", "orders-db", "maintenance", ""}, // not signed in
		{"c-77", "license-broker", "incident", ""}, // a customer
		{"mila", "no-such-service", "maintenance", ""},
	} {
		if _, known := l.H.Devices[c.user]; !known && c.user != "rival" {
			// Not signed in at all: no token the issuer knows, no device.
			r := l.H.Do(c.user, "POST", "/v1/sessions", map[string]string{"service": c.service, "purpose": c.purpose})
			if r.Status != 401 {
				t.Errorf("an unknown caller was answered %d %s", r.Status, r.Raw)
			}
			continue
		}
		s, err := l.Open(c.user, c.service, c.purpose)
		if err == nil || s.Grant != "" {
			t.Errorf("%s got a session on %s", c.user, c.service)
		}
		t.Logf("%-52s -> %d %s", "session for "+c.user+" on "+c.service+" ("+c.purpose+")", s.Result.Status, s.Result.Code())
	}

	// The relay's client port speaks only its own protocol.
	raw, err := tls.Dial("tcp", l.Relays[0].ClientAddr, identity.ClientTLS(nil, l.CA.Pool(), TrustDomain, identity.RoleRelay, ""))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(raw, "GET / HTTP/1.1\r\nHost: orders-db\r\n\r\n")
	raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	head, _ := io.ReadAll(io.LimitReader(raw, 256))
	raw.Close()
	if strings.HasPrefix(string(head), "HTTP/1.1 200") {
		t.Errorf("plain request answered: %q", head)
	}

	// The tunnel port admits connectors of this deployment only.
	before := len(l.Relays[0].Relay.Connectors())
	foreign, _ := identity.NewCA(TrustDomain, time.Hour) // same name, another authority
	for name, leaf := range map[string]func() (*identity.Leaf, error){
		"certificate of a foreign authority": func() (*identity.Leaf, error) {
			return foreign.Issue(identity.Connector(TrustDomain, Tenant, Environment, Site, "connector-9"), time.Hour)
		},
		"workload certificate posing as a connector": func() (*identity.Leaf, error) {
			return l.CA.Issue(identity.Workload(TrustDomain, Tenant, Environment, "shop-web"), time.Hour)
		},
		"relay certificate of another zone": func() (*identity.Leaf, error) {
			return l.CA.Issue(identity.Relay(TrustDomain, "zone-x"), time.Hour)
		},
	} {
		lf, err := leaf()
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.Dial("tcp", l.Relays[0].TunnelAddr, identity.ClientTLS(&lf.TLS, l.CA.Pool(), TrustDomain, identity.RoleRelay, "", relay.ALPN))
		if err == nil {
			// In TLS 1.3 the server's verdict on the client certificate
			// arrives after the handshake returns.
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err = c.Read(make([]byte, 1))
			c.Close()
		}
		var ne interface{ Timeout() bool }
		if errors.As(err, &ne) && ne.Timeout() {
			// Still connected is acceptable only if it was not registered.
			err = nil
		}
		t.Logf("%-52s -> %v", name, err)
	}
	time.Sleep(300 * time.Millisecond)
	if after := len(l.Relays[0].Relay.Connectors()); after != before {
		t.Errorf("the relay registered %d connectors, had %d", after, before)
	}

	// The instance API admits nobody without a certificate of this authority.
	for name, cfg := range map[string]*tls.Config{
		"instance API without a certificate": identity.ClientTLS(nil, l.CA.Pool(), TrustDomain, identity.RoleControl, ""),
	} {
		c, err := tls.Dial("tcp", l.ControlAddr, cfg)
		if err == nil {
			io.WriteString(c, "POST /agent/v1/sync HTTP/1.1\r\nHost: control\r\nContent-Length: 2\r\n\r\n{}")
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			b, _ := io.ReadAll(io.LimitReader(c, 64))
			c.Close()
			if strings.HasPrefix(string(b), "HTTP/1.1 200") {
				t.Errorf("%s: answered %q", name, b)
			}
		}
	}

	// A connector of another organisation joins the same relay. It is a
	// legitimate participant - and it never receives this organisation's
	// flows, even when it is the only connector left.
	rival, err := l.StartConnector("rival-1", ConnectorOptions{Tenant: "rival"})
	if err != nil {
		t.Fatal(err)
	}
	dumpOnFailure(t, rival)
	if !Wait(10*time.Second, func() bool { return len(l.Relays[0].Relay.Connectors()) == before+1 }) {
		t.Fatal("the rival's connector did not join")
	}
	// The rival's own genuine grant now has somewhere to go - to the rival's
	// connector, which knows nothing of this organisation's services.
	rg, _, _ := issuer(l.H.Server.Keys.Grant.Private, nil).Issue(claims("rival", attacker), time.Minute)
	_, err = d.Dial(ctx, "orders-db", rg, audience, attacker)
	refused("the rival's grant with the rival's connector present", err)
	if n := total(l); n != 0 {
		t.Fatalf("destinations saw %d connections during the attempts", n)
	}

	// The counter works: the genuine user with the genuine device gets in.
	c, err := l.Dial(0, "orders-db", real)
	if err != nil {
		t.Fatalf("genuine access: %v", err)
	}
	if err := echo(c, "genuine"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if n := l.Dests["orders-db"].Accepted.Load(); n != 1 {
		t.Fatalf("destination counted %d connections for one genuine flow", n)
	}

	procs[0].Stop()
	if !Wait(10*time.Second, func() bool { return len(l.Relays[0].Relay.Connectors()) == 1 }) {
		t.Fatal("the stopped connector is still registered")
	}
	_, err = l.Dial(0, "orders-db", real)
	if status, reason := refusal(err); status != 503 || reason != relay.ReasonNoConnector {
		t.Fatalf("with only the rival's connector left: %d %q %v", status, reason, err)
	}
	if n := total(l); n != 1 {
		t.Fatalf("destinations saw %d connections", n)
	}

	// A connector accepts no connections at all: it only dials out.
	if out, err := exec.Command("lsof", "-nP", "-a", "-p", strconv.Itoa(rival.Cmd.Process.Pid), "-iTCP", "-sTCP:LISTEN").Output(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
		t.Errorf("the connector listens:\n%s", out)
	}
}

// task is a delegated AI task with its own key.
type task struct {
	ID  string
	Key ed25519.PrivateKey
}

func (k *task) jwk() json.RawMessage {
	b, _ := json.Marshal(jose.NewJWK(k.Key.Public().(ed25519.PublicKey)))
	return b
}

func (k *task) proof() map[string]string {
	p, _ := grant.Prove(k.ID, control.ProofAudience, k.Key, time.Now())
	return map[string]string{control.ProofHeader: p}
}

func newKey() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k
}

// T09: ending a parent task takes every descendant's access away - what
// they could still ask for and what they already hold open.
func TestT09RevokingAParentEndsEveryDescendant(t *testing.T) {
	l, _ := startWith(t, Options{}, 1)
	bot := identity.Workload(TrustDomain, Tenant, Environment, "assistant")
	root := func() *task {
		k := &task{Key: newKey()}
		r := l.H.Do("mila", "POST", "/v1/delegations", map[string]any{"agent": "db-assistant", "task": "check slow queries", "tools": []string{"connect:orders-db"}, "budget": 20, "minutes": 20, "jwk": k.jwk()})
		if r.Status != 201 {
			t.Fatalf("delegation: %d %s", r.Status, r.Raw)
		}
		k.ID = r.Body["id"].(string)
		return k
	}
	child := func(parent *task, agent string) *task {
		k := &task{Key: newKey()}
		r := l.Peer(bot, "POST", "/v1/delegations/"+parent.ID+"/children", map[string]any{"agent": agent, "task": "sub-task", "tools": []string{"connect:orders-db", "connect:admin-ssh"}, "budget": 5, "minutes": 10, "jwk": k.jwk()}, parent.proof())
		if r.Status != 201 {
			t.Fatalf("child of %s: %d %s", parent.ID, r.Status, r.Raw)
		}
		k.ID = r.Body["id"].(string)
		return k
	}
	session := func(k *task) control.Result {
		return l.Peer(bot, "POST", "/v1/delegations/"+k.ID+"/sessions", map[string]any{"service": "orders-db", "purpose": "maintenance", "jwk": k.jwk()}, k.proof())
	}
	open := func(k *task) (*tunnel.Conn, string) {
		t.Helper()
		r := session(k)
		if r.Status != 201 {
			t.Fatalf("session of task %s: %d %s", k.ID, r.Status, r.Raw)
		}
		g := r.Body["grant"].(string)
		c, err := l.Dialer(0).Dial(context.Background(), "orders-db", g, r.Body["audience"].(string), k.Key)
		if err != nil {
			t.Fatalf("flow of task %s: %v", k.ID, err)
		}
		if err := echo(c, "task "+k.ID); err != nil {
			t.Fatal(err)
		}
		return c, g
	}

	parent := root()
	kid := child(parent, "query-planner")
	grandkid := child(kid, "index-advisor")
	other := root() // an unrelated task of the same person

	// A task gets what it was given and nothing else.
	if r := l.Peer(bot, "POST", "/v1/delegations/"+kid.ID+"/sessions", map[string]any{"service": "admin-ssh", "purpose": "maintenance", "jwk": kid.jwk()}, kid.proof()); r.Status != 403 || r.Code() != "tool_not_delegated" {
		t.Fatalf("child reached for a tool its parent never had: %d %s", r.Status, r.Raw)
	}
	thief := &task{ID: kid.ID, Key: newKey()}
	if r := session(thief); r.Status != 403 {
		t.Fatalf("another key used the task: %d %s", r.Status, r.Raw)
	}

	flows := map[string]*tunnel.Conn{}
	grants := map[string]string{}
	for name, k := range map[string]*task{"parent": parent, "child": kid, "grandchild": grandkid, "unrelated": other} {
		flows[name], grants[name] = open(k)
		defer flows[name].Close()
	}
	own, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	ownFlow, err := l.Dial(0, "orders-db", own)
	if err != nil {
		t.Fatal(err)
	}
	defer ownFlow.Close()
	opened := l.Dests["orders-db"].Accepted.Load()

	// Somebody else cannot end the task; its owner can.
	if r := l.H.Do("kosta", "POST", "/v1/delegations/"+parent.ID+"/revoke", map[string]any{"reason": "x"}); r.Status != 404 {
		t.Fatalf("a stranger revoked the task: %d %s", r.Status, r.Raw)
	}
	rv := l.H.Do("mila", "POST", "/v1/delegations/"+parent.ID+"/revoke", map[string]any{"reason": "task finished"})
	if rv.Status != 202 || len(rv.Body["ended"].([]any)) != 3 {
		t.Fatalf("revoke: %d %s", rv.Status, rv.Raw)
	}
	for _, name := range []string{"parent", "child", "grandchild"} {
		took, ok := ended(flows[name], 10*time.Second)
		if !ok {
			t.Fatalf("the open flow of the %s survived the revocation", name)
		}
		t.Logf("flow of the %s closed %v after the revocation", name, took.Round(time.Millisecond))
	}
	// Held grants are dead, and no new ones are issued.
	for name, k := range map[string]*task{"parent": parent, "child": kid, "grandchild": grandkid} {
		_, err := l.Dialer(0).Dial(context.Background(), "orders-db", grants[name], "connector:"+Site, k.Key)
		if status, reason := refusal(err); status != 403 || reason != "grant_revoked" {
			t.Errorf("held grant of the %s: %d %q %v", name, status, reason, err)
		}
		if r := session(k); r.Status != 403 || r.Code() != "delegation_ended" {
			t.Errorf("new session for the %s: %d %s", name, r.Status, r.Raw)
		}
	}
	if r := l.Peer(bot, "POST", "/v1/delegations/"+kid.ID+"/children", map[string]any{"agent": "late", "task": "t", "tools": []string{"connect:orders-db"}, "budget": 1, "minutes": 1, "jwk": thief.jwk()}, kid.proof()); r.Status != 403 {
		t.Errorf("an ended task delegated further: %d %s", r.Status, r.Raw)
	}
	// Nothing else was touched.
	if err := echo(flows["unrelated"], "still here"); err != nil {
		t.Errorf("an unrelated task lost its flow: %v", err)
	}
	if err := echo(ownFlow, "me too"); err != nil {
		t.Errorf("the owner's own session was closed: %v", err)
	}
	if n := l.Dests["orders-db"].Accepted.Load(); n != opened {
		t.Errorf("destination saw %d connections after the revocation, %d before", n, opened)
	}
	// Every enforcement point confirmed the revocation.
	st := l.H.Do("oto", "GET", "/v1/revocations", nil)
	if st.Status != 200 {
		t.Fatalf("revocation status: %d %s", st.Status, st.Raw)
	}
}

// T10, first half: the control link is lost. Critical sessions end within
// the lease, which the verifier itself bounds at 60 seconds; nothing gains
// access; ordinary flows continue.
func TestT10ControlLinkLost(t *testing.T) {
	ttl := 4 * time.Second
	if os.Getenv("STIT_ACCEPTANCE_FULL") != "" {
		ttl = lease.MaxTTL // the real minute
	}
	l, _ := startWith(t, Options{LeaseTTL: ttl}, 1)

	// The bound is not a setting: a longer lease is refused by whoever
	// verifies it, and the issuer cannot be configured past it.
	if lease.MaxTTL > 60*time.Second {
		t.Fatalf("lease bound is %v", lease.MaxTTL)
	}
	lk, _ := l.H.Trust.LeaseKeys()
	long, _ := lease.Issue(lease.Claims{Issuer: "x", Instance: "connector-1", Tenant: Tenant, Environment: Environment}, time.Hour, time.Now(), l.H.Server.Keys.Lease.ID, l.H.Server.Keys.Lease.Private)
	if c, err := lease.Verify(long, lk, Tenant, Environment, "connector-1", time.Now()); err != nil || c.Expires-c.IssuedAt > 60 {
		t.Fatalf("issuer produced a lease of %v seconds: %v", c, err)
	}

	critical, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err, string(ordinary.Result.Raw))
	}
	cf, err := l.Dial(0, "orders-db", critical)
	if err != nil {
		t.Fatal(err)
	}
	defer cf.Close()
	of, err := l.Dial(0, "orders-broker", ordinary)
	if err != nil {
		t.Fatal(err)
	}
	defer of.Close()
	if err := echo(cf, "critical"); err != nil {
		t.Fatal(err)
	}
	if err := echo(of, "ordinary"); err != nil {
		t.Fatal(err)
	}

	l.StopControl()
	took, ok := ended(cf, ttl+5*time.Second)
	if !ok {
		t.Fatalf("the critical session was still open %v after the link was lost", took)
	}
	if took > ttl+2*time.Second {
		t.Fatalf("the critical session ended after %v, lease is %v", took, ttl)
	}
	t.Logf("critical session ended %v after the control link was lost (lease %v, bound %v)", took.Round(10*time.Millisecond), ttl, lease.MaxTTL)

	// No new critical flow, although the grant itself is still valid.
	_, err = l.Dial(0, "orders-db", critical)
	if status, reason := refusal(err); status != 503 || (reason != "lease_expired" && reason != relay.ReasonNoConnector) {
		t.Fatalf("critical flow without a lease: %d %q %v", status, reason, err)
	}
	accepted := l.Dests["orders-db"].Accepted.Load()
	// The ordinary flow lives on, and its session still opens flows: that is
	// the availability side of the trade, limited by the grant's lifetime.
	if err := echo(of, "still ordinary"); err != nil {
		t.Fatalf("an ordinary flow was cut with the link: %v", err)
	}
	of2, err := l.Dial(0, "orders-broker", ordinary)
	if err != nil {
		t.Fatalf("ordinary flow under an existing grant: %v", err)
	}
	of2.Close()
	// Nothing was gained: the ordinary grant opens nothing critical.
	_, err = l.Dial(0, "orders-db", ordinary)
	if status, _ := refusal(err); status == 0 || err == nil {
		t.Fatalf("an ordinary grant opened a critical service: %v", err)
	}
	if n := l.Dests["orders-db"].Accepted.Load(); n != accepted {
		t.Fatalf("the critical destination saw %d new connections without a lease", n-accepted)
	}

	// The link returns: the lease is renewed and work resumes.
	if err := l.StartControl(); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAvailable("orders-db", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	var again *tunnel.Conn
	if !Wait(15*time.Second, func() bool {
		again, err = l.Dial(0, "orders-db", critical)
		return err == nil
	}) {
		t.Fatalf("after the link returned: %v", err)
	}
	if err := echo(again, "back"); err != nil {
		t.Fatal(err)
	}
	again.Close()
	// The loss is on the record once the instance could report it.
	if !Wait(10*time.Second, func() bool {
		r := l.H.Do("ana", "GET", "/v1/audit?action=lease.lost&limit=10", nil)
		list, _ := r.Body["events"].([]any)
		return len(list) > 0
	}) {
		t.Error("the lost lease never reached the audit trail")
	}
}

// bundleOf extracts the bundle envelope of a sync answer.
func bundleOf(resp []byte) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(resp, &m) != nil || string(m["bundle"]) == "null" {
		return nil
	}
	return m["bundle"]
}

func withBundle(resp []byte, b json.RawMessage) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(resp, &m) != nil {
		return resp
	}
	m["bundle"] = b
	out, _ := json.Marshal(m)
	return out
}

// T10, second half: an old policy and an unsigned one are offered over the
// distribution channel. Neither is taken, the rejection is reported, and
// what the current policy took away stays away.
func TestT10OldAndUnsignedPoliciesAreNotTaken(t *testing.T) {
	l, _ := startWith(t, Options{}, 0)
	// Record the first bundle the connector is given.
	seen := make(chan json.RawMessage, 8)
	l.SetTamper(func(instance string, resp []byte) []byte {
		if b := bundleOf(resp); b != nil {
			select {
			case seen <- b:
			default:
			}
		}
		return resp
	})
	p, err := l.StartConnector("connector-1", ConnectorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dumpOnFailure(t, p)
	if err := l.WaitAvailable("orders-broker", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	var first json.RawMessage
	select {
	case first = <-seen:
	case <-time.After(5 * time.Second):
		t.Fatal("no bundle was delivered")
	}
	held, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Dial(0, "orders-broker", held)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// The second revision takes the operators' way to the broker away.
	src := string(l.Source)
	i := strings.Index(src, "name: orders-broker-ops")
	if i < 0 {
		t.Fatal("the example changed")
	}
	startDoc := strings.LastIndex(src[:i], "apiVersion:")
	endDoc := strings.Index(src[i:], "\n---")
	next := src[:startDoc]
	if endDoc >= 0 {
		next += strings.TrimPrefix(src[i+endDoc+len("\n---"):], "\n")
	}
	next = strings.TrimSuffix(strings.TrimSpace(next), "---") + "\n"
	revision := func() int64 {
		for _, c := range l.Relays[0].Relay.Connectors() {
			if c.Hello != nil {
				return c.Hello.Revision
			}
		}
		return 0
	}
	before := revision()
	if _, r := l.H.Release([]byte(next)); r.Status != 202 {
		t.Fatalf("second release: %d %s", r.Status, r.Raw)
	}
	if !Wait(15*time.Second, func() bool { return revision() > before }) {
		t.Fatalf("the connector stayed on revision %d", revision())
	}
	current := revision()
	accepted := l.Dests["orders-broker"].Accepted.Load()
	denied := func(when string) {
		t.Helper()
		_, err := l.Dial(0, "orders-broker", held)
		if status, reason := refusal(err); err == nil || status == 0 {
			t.Fatalf("%s: the old grant opened a flow (%v)", when, err)
		} else {
			t.Logf("%-46s old grant -> %d %s", when, status, reason)
		}
		if n := l.Dests["orders-broker"].Accepted.Load(); n != accepted {
			t.Fatalf("%s: the destination saw %d new connections", when, n-accepted)
		}
	}
	denied("after the new revision")
	// The control plane answers from the released policy. Until the rollout
	// of the new revision has finished that is still the old one, and what
	// it issues is refused at the connector (above); once the rollout is
	// complete it issues nothing under the removed rule.
	var last *Session
	if !Wait(15*time.Second, func() bool {
		s, err := l.Open("oto", "orders-broker", "incident")
		last = s
		return err != nil
	}) {
		t.Fatalf("a new session under the removed rule: %s", last.Result.Raw)
	}
	denied("after the rollout finished")

	rejections := func() int {
		r := l.H.Do("ana", "GET", "/v1/audit?actionPrefix=bundle.&outcome=deny&limit=100", nil)
		list, _ := r.Body["events"].([]any)
		return len(list)
	}
	offer := func(name string, forged json.RawMessage) {
		t.Helper()
		n := rejections()
		l.SetTamper(func(instance string, resp []byte) []byte { return withBundle(resp, forged) })
		// Any change wakes the long poll; a revocation of nothing will do.
		l.H.Do("oto", "POST", "/v1/subjects/nobody-"+strconv.Itoa(n)+"/revoke", map[string]string{"reason": "wake"}, l.H.WithProof("oto"))
		ok := Wait(15*time.Second, func() bool { return rejections() > n })
		l.SetTamper(nil)
		if !ok {
			t.Fatalf("%s: the rejection was never reported", name)
		}
		if got := revision(); got != current {
			t.Fatalf("%s: the connector moved to revision %d", name, got)
		}
		denied(name)
	}

	// 1. The genuine, fully signed, older bundle.
	offer("replayed older bundle", first)

	// 2. A "newer" bundle made from the old one: same signatures over a
	// changed payload, then signed by the attacker, then by the control
	// plane's release key alone - which is what a taken-over control plane
	// could produce without the independent cosigner.
	var env struct {
		PayloadType string            `json:"payloadType"`
		Payload     string            `json:"payload"`
		Signatures  []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(first, &env); err != nil {
		t.Fatal(err)
	}
	payload, err := jose.UnB64(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]json.RawMessage
	if err := json.Unmarshal(payload, &manifest); err != nil {
		t.Fatal(err)
	}
	// Each offer is a different document: an instance reports a repeated
	// rejection of the very same bundle only once a minute.
	forged := func(n int64) []byte {
		manifest["revision"] = json.RawMessage(strconv.FormatInt(current+n, 10))
		out, _ := json.Marshal(manifest)
		return out
	}
	env.Payload = jose.B64(forged(5))
	stale, _ := json.Marshal(env)
	offer("changed payload under the old signatures", stale)

	env.Signatures = nil
	env.Payload = jose.B64(forged(6))
	unsigned, _ := json.Marshal(env)
	offer("no signatures at all", unsigned)

	release := l.H.Server.Keys.Bundle
	offer("signed by an unknown key", sealed(t, env.PayloadType, forged(7), "attacker", newKey()))
	offer("signed by the release key alone", sealed(t, env.PayloadType, forged(8), release.ID, release.Private))
	// The same signature listed twice is still one signer.
	var once struct {
		PayloadType string            `json:"payloadType"`
		Payload     string            `json:"payload"`
		Signatures  []json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(sealed(t, env.PayloadType, forged(9), release.ID, release.Private), &once); err != nil {
		t.Fatal(err)
	}
	once.Signatures = append(once.Signatures, once.Signatures[0])
	twice, _ := json.Marshal(once)
	offer("the release key's signature listed twice", twice)
	offer("release key and an unknown second signer", sealed(t, env.PayloadType, forged(10), release.ID, release.Private, "cosign-2", newKey()))
	offer("not a bundle", json.RawMessage(`{"payloadType":"text/plain","payload":"aGk","signatures":[]}`))
}

// T12, first half: an enforcement point comes back from a backup taken
// before a revocation. It does nothing with that state until the control
// plane has brought it forward, and the revoked grant stays revoked.
func TestT12RestoredConnectorDoesNoWorkUntilConfirmed(t *testing.T) {
	l, procs := startWith(t, Options{}, 1)
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	flow, err := l.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()

	state := filepath.Join(l.Dir, "connector-"+Tenant+"-connector-1", "state")
	backup := filepath.Join(l.Dir, "backup")
	if err := os.CopyFS(backup, os.DirFS(state)); err != nil {
		t.Fatal(err)
	}

	if r := l.H.Do("oto", "POST", "/v1/sessions/"+s.ID+"/revoke", map[string]string{"reason": "laptop stolen"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	if took, ok := ended(flow, 10*time.Second); !ok {
		t.Fatal("the flow survived the revocation")
	} else {
		t.Logf("flow closed %v after the revocation", took.Round(time.Millisecond))
	}
	_, err = l.Dial(0, "orders-db", s)
	if status, reason := refusal(err); status != 403 || reason != "grant_revoked" {
		t.Fatalf("revoked grant: %d %q %v", status, reason, err)
	}
	accepted := l.Dests["orders-db"].Accepted.Load()

	// Disaster and restore: the state directory is the one from before.
	procs[0].Stop()
	if !Wait(10*time.Second, func() bool { return len(l.Relays[0].Relay.Connectors())+len(l.Relays[1].Relay.Connectors()) == 0 }) {
		t.Fatal("the stopped connector is still registered")
	}
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(state, os.DirFS(backup)); err != nil {
		t.Fatal(err)
	}
	l.StopControl() // and the control plane cannot be reached yet
	p, err := l.StartConnector("connector-1", ConnectorOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dumpOnFailure(t, p)
	if !Wait(10*time.Second, func() bool {
		for _, c := range l.Relays[0].Relay.Connectors() {
			if c.Hello != nil && c.Hello.Revision > 0 {
				return true
			}
		}
		return false
	}) {
		t.Fatal("the restored connector did not come up with its stored policy")
	}
	// It holds a valid, signed policy in which the grant is not revoked -
	// and uses it for nothing.
	for i := 0; i < 3; i++ {
		_, err = l.Dial(0, "orders-db", s)
		status, reason := refusal(err)
		if err == nil || status != 503 {
			t.Fatalf("restored connector worked from its backup: %d %q %v", status, reason, err)
		}
		t.Logf("restored, control unreachable -> %d %s", status, reason)
	}
	fresh, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Dial(0, "orders-db", fresh); err == nil {
		t.Fatal("restored connector opened a flow before its state was confirmed")
	}
	if n := l.Dests["orders-db"].Accepted.Load(); n != accepted {
		t.Fatalf("destination saw %d connections from an unconfirmed connector", n-accepted)
	}

	// The control plane is reachable again: the connector is brought
	// forward, the revoked grant is still revoked, new work resumes.
	if err := l.StartControl(); err != nil {
		t.Fatal(err)
	}
	if err := l.WaitAvailable("orders-db", 1, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	_, err = l.Dial(0, "orders-db", s)
	if status, reason := refusal(err); status != 403 || reason != "grant_revoked" {
		t.Fatalf("revoked grant after the restore: %d %q %v", status, reason, err)
	}
	c, err := l.Dial(0, "orders-db", fresh)
	if err != nil {
		t.Fatalf("new work after confirmation: %v", err)
	}
	if err := echo(c, "confirmed"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	// The step back was noticed and recorded.
	r := l.H.Do("ana", "GET", "/v1/audit?action=instance.regressed&limit=10", nil)
	if list, _ := r.Body["events"].([]any); len(list) == 0 {
		t.Errorf("the regression of the instance is not on the record: %s", r.Raw)
	}
}

// T12, second half: the control plane itself is restored from a backup
// taken before a revocation. Enforcement points know more than it does. It
// notices, issues nothing new, and reconciling voids everything older.
func TestT12RestoredControlPlaneIssuesNothingUntilReconciled(t *testing.T) {
	mem := store.NewMemory()
	l, _ := startWith(t, Options{Store: mem}, 1)
	revoked, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	kept, err := l.Open("oto", "orders-broker", "incident")
	if err != nil {
		t.Fatal(err)
	}
	keptFlow, err := l.Dial(0, "orders-broker", kept)
	if err != nil {
		t.Fatal(err)
	}
	defer keptFlow.Close()

	backup := mem.Backup() // the nightly backup

	if r := l.H.Do("oto", "POST", "/v1/sessions/"+revoked.ID+"/revoke", map[string]string{"reason": "account taken over"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}
	if !Wait(10*time.Second, func() bool {
		_, err := l.Dial(0, "orders-db", revoked)
		_, reason := refusal(err)
		return reason == "grant_revoked"
	}) {
		t.Fatal("the revocation did not reach the connector")
	}
	accepted := l.Dests["orders-db"].Accepted.Load()

	// The database is lost and restored from the backup: in it, the session
	// was never revoked.
	if err := l.RestoreControl(backup); err != nil {
		t.Fatal(err)
	}
	if r := l.H.Do("oto", "GET", "/v1/sessions", nil); !strings.Contains(string(r.Raw), revoked.ID) {
		t.Fatalf("the restored database does not know the session: %s", r.Raw)
	}
	// The connector reports what it holds; the control plane sees that it
	// holds more than the database.
	if !Wait(15*time.Second, func() bool {
		r := l.H.Do("oto", "GET", "/v1/recovery", nil)
		return r.Status == 200 && r.Body["consistent"] == false
	}) {
		t.Fatal("the restored control plane did not notice that it is behind")
	}
	// The enforcement point never forgot.
	_, err = l.Dial(0, "orders-db", revoked)
	if status, reason := refusal(err); status != 403 || reason != "grant_revoked" {
		t.Fatalf("revoked grant after the restore of the control plane: %d %q %v", status, reason, err)
	}
	// Nothing new is issued from a state known to be incomplete.
	for _, try := range []struct{ user, service, purpose string }{{"mila", "orders-db", "maintenance"}, {"oto", "orders-broker", "incident"}} {
		s, err := l.Open(try.user, try.service, try.purpose)
		if err == nil || s.Result.Code() != "state_inconsistent" {
			t.Fatalf("session for %s from an inconsistent state: %d %s", try.user, s.Result.Status, s.Result.Raw)
		}
	}
	k := &task{Key: newKey()}
	if r := l.H.Do("mila", "POST", "/v1/delegations", map[string]any{"agent": "a", "task": "t", "tools": []string{"connect:orders-db"}, "budget": 1, "minutes": 1, "jwk": k.jwk()}); r.Code() != "state_inconsistent" {
		t.Fatalf("delegation from an inconsistent state: %d %s", r.Status, r.Raw)
	}
	shop := identity.Workload(TrustDomain, Tenant, Environment, "shop-web")
	if r := l.Peer(shop, "POST", "/v1/operations/order.read/authorize", map[string]any{"subjectToken": "token-c-77", "resource": map[string]string{"type": "order", "id": "o-1001"}, "jwk": k.jwk()}, nil); r.Code() != "state_inconsistent" {
		t.Fatalf("operation grant from an inconsistent state: %d %s", r.Status, r.Raw)
	}
	if _, r := l.H.Release(l.Source); r.Status == 202 {
		t.Fatalf("a release from an inconsistent state: %s", r.Raw)
	}
	// Taking access away still works, and so does looking.
	if r := l.H.Do("oto", "POST", "/v1/subjects/kosta/revoke", map[string]string{"reason": "precaution"}, l.H.WithProof("oto")); r.Status != 202 {
		t.Fatalf("revocation in an inconsistent state: %d %s", r.Status, r.Raw)
	}
	if r := l.H.Do("ana", "GET", "/v1/audit?action=control.state_regressed", nil); !strings.Contains(string(r.Raw), "control.state_regressed") {
		t.Fatalf("the regression is not on the record: %s", r.Raw)
	}
	// Work that was already running is not cut by the restore itself.
	if err := echo(keptFlow, "still running"); err != nil {
		t.Fatalf("a running flow was cut: %v", err)
	}

	// Reconciling is a privileged, recorded act.
	if r := l.H.Do("mila", "POST", "/v1/recovery/reconcile", map[string]string{"reason": "x"}); r.Status != 403 {
		t.Fatalf("anybody may reconcile: %d %s", r.Status, r.Raw)
	}
	rc := l.H.Do("oto", "POST", "/v1/recovery/reconcile", map[string]string{"reason": "restore of 17 December"}, l.H.WithProof("oto"))
	if rc.Status != 202 {
		t.Fatalf("reconcile: %d %s", rc.Status, rc.Raw)
	}
	// Everything issued before it is void everywhere - also what the lost
	// revocations would have covered, whatever they were.
	if took, ok := ended(keptFlow, 10*time.Second); !ok {
		t.Fatal("a flow from before the reconciliation survived it")
	} else {
		t.Logf("older flow closed %v after the reconciliation", took.Round(time.Millisecond))
	}
	for name, s := range map[string]*Session{"revoked": revoked, "kept": kept} {
		svc := "orders-db"
		if name == "kept" {
			svc = "orders-broker"
		}
		_, err := l.Dial(0, svc, s)
		if status, reason := refusal(err); status != 403 || reason != "grant_revoked" {
			t.Fatalf("%s grant after the reconciliation: %d %q %v", name, status, reason, err)
		}
	}
	if n := l.Dests["orders-db"].Accepted.Load(); n != accepted {
		t.Fatalf("the destination saw %d connections it should not have", n-accepted)
	}
	// People sign in again and work continues.
	time.Sleep(1100 * time.Millisecond)
	if r := l.H.Do("oto", "GET", "/v1/recovery", nil); r.Body["consistent"] != true {
		t.Fatalf("still inconsistent: %s", r.Raw)
	}
	fresh, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatalf("new session after the reconciliation: %v %s", err, fresh.Result.Raw)
	}
	var c *tunnel.Conn
	if !Wait(10*time.Second, func() bool {
		c, err = l.Dial(0, "orders-db", fresh)
		return err == nil
	}) {
		t.Fatalf("new flow after the reconciliation: %v", err)
	}
	if err := echo(c, "after"); err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// sealed builds a DSSE envelope over payload signed with the given
// (key id, key) pairs.
func sealed(t *testing.T, payloadType string, payload []byte, signers ...any) json.RawMessage {
	t.Helper()
	e := dsse.New(payloadType, payload)
	for i := 0; i+1 < len(signers); i += 2 {
		if err := e.Sign(signers[i].(string), signers[i+1].(ed25519.PrivateKey)); err != nil {
			t.Fatal(err)
		}
	}
	return e.Marshal()
}

// T02: the protection mark of a private service follows what was really
// observed about direct paths to it. A path nobody tested gives no mark; a
// path found open takes the mark away; a change of the network layout voids
// the proof.
func TestT02DirectPathsAreClosedOrUnverified(t *testing.T) {
	addrs, err := pathprobe.HostAddresses()
	if err != nil || len(addrs) == 0 {
		t.Skip("this machine has no address besides loopback to probe from")
	}
	l, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	_, portText, _ := net.SplitHostPort(l.Dests["orders-db"].Addr)
	port, _ := strconv.Atoi(portText)

	level := func() (float64, string) {
		t.Helper()
		r := l.H.Do("ana", "GET", "/v1/exposure/orders-db", nil)
		if r.Status != 200 {
			t.Fatalf("exposure: %d %s", r.Status, r.Raw)
		}
		return r.Body["coverage"].(map[string]any)["level"].(float64), string(r.Raw)
	}
	submit := func(rep *pathprobe.Report) {
		t.Helper()
		results, _ := json.Marshal(rep)
		for _, e := range rep.Evidence() {
			r := l.H.Do("oto", "POST", "/v1/evidence", map[string]any{"subject": e.Subject, "claim": e.Claim, "passed": e.Passed, "detail": e.Detail,
				"reference": "pathprobe from " + rep.Vantage, "results": json.RawMessage(results)})
			if r.Status != 201 {
				t.Fatalf("evidence %s: %d %s", e.Claim, r.Status, r.Raw)
			}
		}
	}
	probe := func(vantage string) *pathprobe.Report {
		t.Helper()
		rep, err := pathprobe.Probe(context.Background(), pathprobe.Target{Service: "orders-db", Port: port, Addresses: addrs}, pathprobe.Options{Vantage: vantage, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range rep.Paths {
			t.Logf("%-8s %-20s %-10s %s", vantage, p.Claim, p.Verdict, p.Reason)
		}
		return rep
	}
	// The host agent's view: which sockets listen where.
	agent := identity.Agent(TrustDomain, Tenant, Environment, Site, "agent-db-1")
	var held struct {
		rev  int64
		hash string
		acks []map[string]any
	}
	report := func(listeners ...string) {
		t.Helper()
		var ls []map[string]any
		for _, a := range listeners {
			ip, _ := netip.ParseAddr(a)
			fam, scope := "ipv4", "any"
			if ip.Is6() {
				fam = "ipv6"
			}
			if ip.IsLoopback() {
				scope = "loopback"
			}
			ls = append(ls, map[string]any{"proto": "tcp", "family": fam, "address": a, "port": port, "scope": scope, "pid": 1, "process": "postgres", "uid": 70})
		}
		inv := map[string]any{"collectedAt": time.Now().Unix(), "host": map[string]string{"hostname": "db-1"}, "listeners": ls,
			"interfaces": []map[string]any{{"name": "eth0", "addresses": addrs}}}
		// Twice: a sync that hands the instance a bundle is answered by the
		// next one, which acknowledges it, as a real agent does.
		for i := 0; i < 2; i++ {
			req := map[string]any{"instance": agent.Name, "kind": "agent", "version": "test", "inventory": inv, "revision": held.rev, "bundleHash": held.hash, "acks": held.acks}
			held.acks = nil
			r := l.Peer(agent, "POST", "/agent/v1/sync", req, nil)
			if r.Status != 200 {
				t.Fatalf("agent sync: %d %s", r.Status, r.Raw)
			}
			if b := bundleOf(r.Raw); b != nil {
				env, err := dsse.Parse(b)
				if err != nil {
					t.Fatal(err)
				}
				var m struct {
					Revision int64 `json:"revision"`
				}
				payload, _ := jose.UnB64(env.Payload)
				json.Unmarshal(payload, &m)
				held.rev, held.hash = m.Revision, env.Hash()
				held.acks = []map[string]any{{"instance": agent.Name, "revision": m.Revision, "hash": held.hash, "status": "active", "at": time.Now().Unix()}}
			}
		}
	}

	// Nothing was looked at: no mark.
	if lv, raw := level(); lv != 0 || !strings.Contains(raw, "nema dokaza") {
		t.Fatalf("level %v before any check: %s", lv, raw)
	}
	// The host says the service listens on loopback only, and a probe from
	// outside is refused on every address it could try. Still no mark: the
	// private segment has not been tested by anyone.
	report("127.0.0.1")
	outside := probe(pathprobe.VantageOutside)
	for _, p := range outside.Paths {
		if p.Verdict == pathprobe.Open {
			t.Fatalf("a loopback-only service is reachable: %+v", outside.Attempts)
		}
	}
	submit(outside)
	if lv, raw := level(); lv != 0 || !strings.Contains(raw, "privatni segment") {
		t.Fatalf("level %v with an untested segment: %s", lv, raw)
	}
	// A report with nothing conclusive in it is not evidence of anything.
	empty, err := pathprobe.Probe(context.Background(), pathprobe.Target{Service: "orders-db", Port: port, Addresses: []string{"192.0.2.1"}},
		pathprobe.Options{Vantage: pathprobe.VantageSegment, Timeout: 300 * time.Millisecond})
	if err != nil || len(empty.Evidence()) != 0 {
		t.Fatalf("a silent address produced evidence: %+v %v", empty, err)
	}
	// The probe from inside the segment is refused as well: level 1.
	inside := probe(pathprobe.VantageSegment)
	if inside.Paths[0].Verdict != pathprobe.Closed {
		t.Fatalf("segment probe: %+v", inside)
	}
	submit(inside)
	if lv, raw := level(); lv != 1 {
		t.Fatalf("level %v with every path proven closed: %s", lv, raw)
	}
	served := total(l)

	// Somebody rebinds the service to a network address "for a quick test".
	stray, err := net.Listen("tcp", net.JoinHostPort(addrs[0], portText))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := stray.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	again := probe(pathprobe.VantageSegment)
	if again.Paths[0].Verdict != pathprobe.Open {
		t.Fatalf("the open path was not found: %+v", again)
	}
	submit(again)
	if lv, raw := level(); lv != 0 || !strings.Contains(raw, "poslednja provera nije prošla") {
		t.Fatalf("level %v with an open direct path: %s", lv, raw)
	}
	// The host agent sees the same thing from its side, as a finding.
	report("127.0.0.1", addrs[0])
	if f := l.H.Do("ana", "GET", "/v1/findings", nil); !strings.Contains(string(f.Raw), "direct-listener") {
		t.Fatalf("no finding for the stray listener: %s", f.Raw)
	}
	// Closed again and proven again: the mark returns - by a new proof, not
	// by the old one.
	stray.Close()
	report("127.0.0.1")
	if lv, _ := level(); lv != 0 {
		t.Fatalf("level %v came back without a new probe", lv)
	}
	submit(probe(pathprobe.VantageSegment))
	if lv, raw := level(); lv != 1 {
		t.Fatalf("level %v after the path was closed and probed again: %s", lv, raw)
	}
	if f := l.H.Do("ana", "GET", "/v1/findings", nil); strings.Contains(string(f.Raw), "direct-listener") {
		t.Fatalf("the finding stayed: %s", f.Raw)
	}

	// The service moves to another address: what was proven was proven about
	// the old layout.
	moved := strings.Replace(string(l.Source), l.Dests["orders-db"].Addr, "127.0.0.1:1", 1)
	if moved == string(l.Source) {
		t.Fatal("the destination was not found in the policy source")
	}
	if _, r := l.H.Release([]byte(moved)); r.Status != 202 {
		t.Fatalf("release: %d %s", r.Status, r.Raw)
	}
	if !Wait(10*time.Second, func() bool {
		report("127.0.0.1")
		r := l.H.Do("ana", "GET", "/v1/exposure/orders-db", nil)
		return r.Body["revision"] == float64(2)
	}) {
		t.Fatal("the second revision was not rolled out")
	}
	if lv, raw := level(); lv != 0 || !strings.Contains(raw, "privatni segment") {
		t.Fatalf("level %v after the network layout changed: %s", lv, raw)
	}
	if n := total(l); n != served {
		t.Fatalf("the probes reached the service %d times", n-served)
	}
}

// revisionOf reads the revision number of a bundle envelope.
func revisionOf(b json.RawMessage) int64 {
	env, err := dsse.Parse(b)
	if err != nil {
		return 0
	}
	payload, _ := jose.UnB64(env.Payload)
	var m struct {
		Revision int64 `json:"revision"`
	}
	json.Unmarshal(payload, &m)
	return m.Revision
}

// T11: a policy that would cut the operators off does not spread. The
// simulation refuses the obvious case; a candidate that the first instances
// cannot take is stopped at them; emergency access works throughout.
func TestT11PolicyThatCutsManagementDoesNotSpread(t *testing.T) {
	l, _ := startWith(t, Options{}, 4)
	works := func(when string) {
		t.Helper()
		for user, svc := range map[string][2]string{"oto": {"orders-broker", "incident"}, "mila": {"orders-db", "maintenance"}} {
			s, err := l.Open(user, svc[0], svc[1])
			if err != nil {
				t.Fatalf("%s: session of %s: %v %s", when, user, err, s.Result.Raw)
			}
			for relay := range l.Relays {
				c, err := l.Dial(relay, svc[0], s)
				if err != nil {
					t.Fatalf("%s: %s through relay %d: %v", when, svc[0], relay, err)
				}
				if err := echo(c, when); err != nil {
					t.Fatalf("%s: %v", when, err)
				}
				c.Close()
			}
		}
	}
	revisions := func() map[string]int64 {
		out := map[string]int64{}
		for _, c := range l.Relays[0].Relay.Connectors() {
			if c.Hello != nil {
				out[c.Hello.Instance] = c.Hello.Revision
			}
		}
		return out
	}
	works("before")
	base := revisions()

	// The organisation states what must never be lost: operators reach the
	// broker for incidents.
	if r := l.H.Do("vera", "PUT", "/v1/management", map[string]any{"invariants": []map[string]string{{"service": "orders-broker", "principal": "group:ops"}}}, control.Header("If-None-Match", "*")); r.Status != 200 {
		t.Fatalf("management invariant: %d %s", r.Status, r.Raw)
	}

	// 1. A revision that hands the operators' rule to somebody else.
	src := string(l.Source)
	i := strings.Index(src, "name: orders-broker-ops")
	j := i + strings.Index(src[i:], `principals: ["group:ops"]`)
	if i < 0 || j < i {
		t.Fatal("the example changed")
	}
	locked := src[:j] + `principals: ["group:dba"]` + src[j+len(`principals: ["group:ops"]`):]
	number, hash, r := l.H.Propose([]byte(locked))
	if r.Status != 201 {
		t.Fatalf("propose: %d %s", r.Status, r.Raw)
	}
	if a := l.H.Approve("vera", number, hash); a.Status != 201 {
		t.Fatalf("approve: %d %s", a.Status, a.Raw)
	}
	sim := l.H.Do("oto", "POST", "/v1/simulations", map[string]any{"revision": number})
	if rep, _ := sim.Body["report"].(map[string]any); sim.Status != 200 || len(rep["breaksManagement"].([]any)) != 1 {
		t.Fatalf("the simulation did not flag the lock-out: %d %s", sim.Status, sim.Raw)
	}
	if rel := l.H.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash}); rel.Status != 422 || rel.Code() != "release_breaks_management" {
		t.Fatalf("the release was not refused: %d %s", rel.Status, rel.Raw)
	}
	time.Sleep(700 * time.Millisecond) // two hello rounds
	for name, rev := range revisions() {
		if rev != base[name] {
			t.Fatalf("%s moved to revision %d after a refused release", name, rev)
		}
	}
	works("after the refused release")

	// 2. A candidate the simulation has no objection to, which the first
	// instances cannot take (here: it arrives damaged).
	changed := strings.Replace(src, "maxSessionSeconds: 1800", "maxSessionSeconds: 1200", 1)
	if changed == src {
		t.Fatal("the example changed")
	}
	number, hash, r = l.H.Propose([]byte(changed))
	if r.Status != 201 {
		t.Fatalf("propose: %d %s", r.Status, r.Raw)
	}
	if a := l.H.Approve("vera", number, hash); a.Status != 201 {
		t.Fatalf("approve: %d %s", a.Status, a.Raw)
	}
	var mu sync.Mutex
	offered := map[string]bool{}
	candidate := int64(0)
	l.SetTamper(func(instance string, resp []byte) []byte {
		b := bundleOf(resp)
		if b == nil {
			return resp
		}
		mu.Lock()
		defer mu.Unlock()
		rev := revisionOf(b)
		if candidate == 0 || rev != candidate {
			if candidate == 0 && rev > base[instance] {
				candidate = rev
			} else {
				return resp
			}
		}
		offered[instance] = true
		return withBundle(resp, json.RawMessage(strings.Replace(string(b), `"payload":"`, `"payload":"AA`, 1)))
	})
	rel := l.H.Do("oto", "POST", "/v1/releases", map[string]any{"revision": number, "hash": hash})
	if rel.Status != 202 {
		t.Fatalf("release: %d %s", rel.Status, rel.Raw)
	}
	id, _ := rel.Body["id"].(string)
	var view control.Result
	if !Wait(20*time.Second, func() bool {
		view = l.H.Do("ana", "GET", "/v1/releases/"+id, nil)
		st, _ := view.Body["release"].(map[string]any)
		return st["state"] == control.StateHalted
	}) {
		t.Fatalf("the rollout was not halted: %s", view.Raw)
	}
	l.SetTamper(nil)
	mu.Lock()
	n := len(offered)
	mu.Unlock()
	if n == 0 || n > 1 {
		t.Fatalf("the candidate was offered to %d of 4 instances; the first stage is one", n)
	}
	t.Logf("halted: %v; candidate offered to %d of 4 instances", view.Body["release"].(map[string]any)["reason"], n)
	if evs := l.H.Do("ana", "GET", "/v1/audit?action=release.halt", nil); len(evs.Body["events"].([]any)) != 1 {
		t.Fatalf("the halt is not on the record: %s", evs.Raw)
	}
	// Nobody runs the candidate, and everything works as before.
	if err := l.WaitAvailable("orders-db", 4, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	revs := l.H.Do("ana", "GET", "/v1/policies", nil)
	for _, x := range revs.Body["revisions"].([]any) {
		m := x.(map[string]any)
		if m["number"].(float64) == float64(number) && m["state"] == "active" {
			t.Fatal("the halted revision is shown as active")
		}
	}
	works("after the halted rollout")

	// 3. The independent way in: emergency access, with its own record and
	// its own notification, usable while the release is in this state.
	bg := l.H.Do("hana", "POST", "/v1/break-glass", map[string]any{"service": "orders-db", "reason": "rollout halted, checking the database", "incident": "INC-11", "minutes": 10}, l.H.WithProof("hana"))
	if bg.Status != 201 {
		t.Fatalf("break-glass: %d %s", bg.Status, bg.Raw)
	}
	c, err := l.Dialer(1).Dial(context.Background(), "orders-db", bg.Body["grant"].(string), bg.Body["audience"].(string), l.H.Devices["hana"])
	if err != nil {
		t.Fatalf("emergency flow: %v", err)
	}
	if err := echo(c, "emergency"); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if evs := l.H.Do("ana", "GET", "/v1/audit?action=breakglass.open", nil); len(evs.Body["events"].([]any)) != 1 {
		t.Fatalf("emergency access is not on the record: %s", evs.Raw)
	}
	// It is not a way around prohibitions or roles.
	if r := l.H.Do("oto", "POST", "/v1/break-glass", map[string]any{"service": "orders-db", "reason": "I would like to look around", "minutes": 10}, l.H.WithProof("oto")); r.Status != 403 {
		t.Fatalf("emergency access without the role: %d %s", r.Status, r.Raw)
	}
}
