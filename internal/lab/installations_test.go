package lab

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/relay"
)

// A customer with an installation of their own shares nothing with another
// one, even with the same names in both: a person's grant, a connector's
// certificate and an application's certificate of the one are worth nothing
// in the other.
func TestInstallationsTrustNothingOfEachOther(t *testing.T) {
	a, _ := startWith(t, Options{}, 1)
	b, _ := startWith(t, Options{seed: 41}, 1)
	s, err := a.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatalf("at home: %v", err)
	}
	c.Close()

	// The person even trusts the other relay: it is the relay that refuses.
	before := total(b)
	_, err = b.Dialer(0).Dial(context.Background(), "orders-db", s.Grant, s.Audience, s.Key)
	if status, reason := refusal(err); status != 403 {
		t.Errorf("a grant of the other installation: %d %s (%v)", status, reason, err)
	} else {
		t.Logf("the grant: %d %s", status, reason)
	}
	if n := total(b); n != before {
		t.Error("a service was reached")
	}

	for _, id := range []identity.ID{
		identity.Connector(TrustDomain, Tenant, Environment, Site, "connector-1"),
		identity.Workload(TrustDomain, Tenant, Environment, "shop-web"),
	} {
		leaf, err := a.CA.Issue(id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for name, to := range map[string]struct {
			addr, role string
			alpn       []string
		}{
			"tunnel":       {b.Relays[0].TunnelAddr, identity.RoleRelay, []string{relay.ALPN}},
			"instance API": {b.ControlAddr, identity.RoleControl, nil},
		} {
			conn, err := tls.Dial("tcp", to.addr, identity.ClientTLS(&leaf.TLS, b.CA.Pool(), TrustDomain, to.role, "", to.alpn...))
			if err != nil {
				continue
			}
			// TLS 1.3: the refusal of a client certificate comes with the first read.
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, err = conn.Read(make([]byte, 1))
			conn.Close()
			var ne net.Error
			if err == nil || errors.As(err, &ne) && ne.Timeout() {
				t.Errorf("%s of the other installation is let in at the %s: %v", id.Role, name, err)
			}
		}
	}
	if n := len(b.Relays[0].Relay.Connectors()); n != 1 {
		t.Errorf("the relay has %d connectors", n)
	}
}
