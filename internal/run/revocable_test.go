package run

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
)

// The gateway stops talking to a revoked application, also over a connection
// that was open already, and starts again when it has a new certificate.
func TestTheGatewayLeavesARevokedApplication(t *testing.T) {
	ca, err := identity.NewCA("stit.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issue := func(at time.Time) *tls.Certificate {
		ca.Clock = func() time.Time { return at }
		leaf, err := ca.Issue(identity.Workload("stit.test", "workshop", "production", "shop-web"), time.Hour, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return &leaf.TLS
	}
	var cert atomic.Pointer[tls.Certificate]
	cert.Store(issue(now.Add(-10 * time.Minute)))
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	conf := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert.Load(), nil }}
	srv.TLS = conf
	srv.StartTLS()
	defer srv.Close()
	// httptest puts its own certificate first.
	conf.Certificates = nil
	srv.TLS.Certificates = nil

	list := revocation.NewList()
	tr := refuseRevoked(identity.ClientTLS(nil, ca.Pool(), "stit.test", identity.RoleWorkload, "shop-web", "http/1.1"), "shop-web", func() *revocation.List { return list })
	get := func() error {
		req, _ := http.NewRequest("GET", srv.URL, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	list.Merge(revocation.Set{Epoch: 1, Workloads: map[string]int64{"other": now.Unix()}})
	if err := get(); err != nil {
		t.Fatalf("another application was revoked: %v", err)
	}
	list.Merge(revocation.Set{Epoch: 2, Workloads: map[string]int64{"shop-web": now.Add(-5 * time.Minute).Unix()}})
	if err := get(); err == nil {
		t.Fatal("the revoked application is still served")
	}
	cert.Store(issue(now))
	if err := get(); err != nil {
		t.Fatalf("with a new certificate: %v", err)
	}
}
