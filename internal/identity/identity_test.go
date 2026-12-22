package identity

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseRoundTrip(t *testing.T) {
	ids := []ID{
		Control("stit.example"), Relay("stit.example", "zone-a"), Gateway("stit.example", "workshop", "production", "edge-1"), Signer("stit.example", "licenses"),
		Connector("stit.example", "workshop", "production", "belgrade-dc", "connector-1"),
		Agent("stit.example", "workshop", "production", "belgrade-dc", "agent-1"),
		Workload("stit.example", "workshop", "production", "shop-web"),
		Broker("stit.example", "workshop", "production", "orders"),
	}
	for _, id := range ids {
		got, err := Parse(id.String())
		if err != nil || got != id {
			t.Errorf("%s: %+v %v", id, got, err)
		}
	}
	for _, bad := range []string{
		"", "https://stit.example/control", "spiffe:///control", "spiffe://stit.example", "spiffe://stit.example/",
		"spiffe://stit.example/control/extra", "spiffe://stit.example/relay", "spiffe://stit.example/relay/a/b",
		"spiffe://stit.example/tenant/w/env/p/site/s/root/x", "spiffe://stit.example/tenant/w/env/p/workload/",
		"spiffe://stit.example/tenant/w/env/p/workload/a?x=1", "spiffe://stit.example/tenant/w/env/p/workload/a#f",
		"spiffe://user@stit.example/control", "spiffe://stit.example:8443/control", "spiffe://stit.example/Control",
		"spiffe://stit.example/tenant/w/env/p/workload/a%2fb", "spiffe://stit.example/tenant/w/env/p/workload/../x",
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		cs  tls.ConnectionState
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			ch <- res{err: err}
			return
		}
		defer c.Close()
		tc := c.(*tls.Conn)
		tc.SetDeadline(time.Now().Add(3 * time.Second))
		err = tc.Handshake()
		if err == nil {
			tc.Write([]byte("ok"))
		}
		ch <- res{tc.ConnectionState(), err}
	}()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", ln.Addr().String(), client)
	if err == nil {
		// TLS 1.3 reports a rejected client certificate on first read.
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.ReadFull(c, make([]byte, 2))
		c.Close()
	}
	r := <-ch
	if err == nil {
		err = r.err
	}
	return r.cs, err
}

func TestMutualTLS(t *testing.T) {
	ca, err := NewCA("stit.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	relay, _ := ca.Issue(Relay("stit.example", "zone-a"), time.Hour, "127.0.0.1")
	conn, _ := ca.Issue(Connector("stit.example", "workshop", "production", "belgrade-dc", "connector-1"), time.Hour)
	srv := ServerTLS(relay.TLS, ca.Pool(), true, "stit-tunnel/1")

	cs, err := handshake(t, srv, ClientTLS(&conn.TLS, ca.Pool(), "stit.example", RoleRelay, "", "stit-tunnel/1"))
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	id, err := PeerID(cs, "stit.example")
	if err != nil || id.Role != RoleConnector || id.Tenant != "workshop" || id.Site != "belgrade-dc" || id.Name != "connector-1" {
		t.Fatalf("peer id %+v %v", id, err)
	}
	if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != "stit-tunnel/1" {
		t.Fatalf("tls %x alpn %q", cs.Version, cs.NegotiatedProtocol)
	}

	// The client insists on the server's role, not on its host name.
	if _, err := handshake(t, srv, ClientTLS(&conn.TLS, ca.Pool(), "stit.example", RoleControl, "")); err == nil {
		t.Fatal("client accepted a relay where it expected the control plane")
	}
	if _, err := handshake(t, srv, ClientTLS(&conn.TLS, ca.Pool(), "stit.example", RoleRelay, "zone-b")); err == nil {
		t.Fatal("client accepted the wrong zone")
	}
	// No client certificate.
	if _, err := handshake(t, srv, ClientTLS(nil, ca.Pool(), "stit.example", RoleRelay, "")); err == nil {
		t.Fatal("server accepted a client without a certificate")
	}
	// Certificates of another CA, in both directions.
	other, _ := NewCA("stit.example", time.Hour)
	rogue, _ := other.Issue(Connector("stit.example", "workshop", "production", "belgrade-dc", "connector-1"), time.Hour)
	if _, err := handshake(t, srv, ClientTLS(&rogue.TLS, ca.Pool(), "stit.example", RoleRelay, "")); err == nil {
		t.Fatal("server accepted a certificate of another CA")
	}
	fakeRelay, _ := other.Issue(Relay("stit.example", "zone-a"), time.Hour, "127.0.0.1")
	if _, err := handshake(t, ServerTLS(fakeRelay.TLS, other.Pool(), false), ClientTLS(&conn.TLS, ca.Pool(), "stit.example", RoleRelay, "")); err == nil {
		t.Fatal("client accepted a relay of another CA")
	}
	// TLS 1.2 is refused.
	old := ClientTLS(&conn.TLS, ca.Pool(), "stit.example", RoleRelay, "")
	old.MaxVersion = tls.VersionTLS12
	if _, err := handshake(t, srv, old); err == nil {
		t.Fatal("TLS 1.2 accepted")
	}
}

func TestIssueLimits(t *testing.T) {
	ca, _ := NewCA("stit.example", time.Hour)
	if _, err := ca.Issue(Relay("other.example", "a"), time.Hour); err == nil {
		t.Fatal("issued for another trust domain")
	}
	if _, err := ca.Issue(Relay("stit.example", "a"), 365*24*time.Hour); err == nil {
		t.Fatal("issued a long lived certificate")
	}
	if _, err := ca.Issue(ID{TrustDomain: "stit.example", Role: "root"}, time.Hour); err == nil {
		t.Fatal("issued an unknown role")
	}
	keyPEM, _ := ca.KeyPEM()
	loaded, err := LoadCA("stit.example", ca.CertPEM(), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := loaded.Issue(Control("stit.example"), time.Hour, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromCertificate(leaf.TLS.Leaf, "other.example"); err != ErrTrustDomain {
		t.Fatalf("trust domain check: %v", err)
	}
}

// Whoever gets the key of a workload CA signs what they like with it; the
// limits must hold where certificates are checked.
func TestAWorkloadCACountsForItsWorkloadsOnly(t *testing.T) {
	root, err := NewCA("stit.example", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	limited, err := NewWorkloadCA("stit.example", "workshop", "production", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !limited.OnlyWorkloads("workshop", "production") || limited.OnlyWorkloads("workshop", "test") || root.OnlyWorkloads("workshop", "production") {
		t.Error("the scope of a CA is not told apart")
	}
	pool := root.Pool()
	pool.AddCert(limited.Cert)
	// The stolen key: the same certificate without STIT's own check.
	open := *limited.Cert
	open.URIs = nil
	stolen := &CA{TrustDomain: "stit.example", Cert: &open, key: limited.key}

	good := Workload("stit.example", "workshop", "production", "shop-web")
	server, err := root.Issue(Broker("stit.example", "workshop", "production", "orders"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id ID
		ok bool
	}{
		{good, true},
		{Workload("stit.example", "workshop", "test", "shop-web"), false},
		{Workload("stit.example", "other", "production", "shop-web"), false},
		{Broker("stit.example", "workshop", "production", "orders"), false},
		{Connector("stit.example", "workshop", "production", "dc", "c-1"), false},
		{Control("stit.example"), false},
	} {
		if _, err := limited.Issue(c.id, time.Hour); (err == nil) != c.ok {
			t.Errorf("issue %s: %v", c.id, err)
		}
		leaf, err := stolen.Issue(c.id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		// As a client ...
		cs, err := handshake(t, ServerTLS(server.TLS, pool, true), ClientTLS(&leaf.TLS, pool, "stit.example", RoleBroker, ""))
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if id, err := PeerID(cs, "stit.example"); (err == nil) != c.ok || c.ok && id != c.id {
			t.Errorf("client %s: %v, %v", c.id, id, err)
		}
		// ... and as a server.
		if _, err := handshake(t, ServerTLS(leaf.TLS, pool, false), ClientTLS(nil, pool, "stit.example", c.id.Role, "")); (err == nil) != c.ok {
			t.Errorf("server %s: %v", c.id, err)
		}
	}
}
