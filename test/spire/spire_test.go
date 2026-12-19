// Package spire checks STIT's identities against X.509-SVIDs issued by a real
// SPIRE server through the SPIRE Workload API. It runs when STIT_SPIRE_DIR
// holds the SVIDs written by `spire-agent api fetch x509 -write` (see run.sh;
// CI does this).
package spire

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/brstic/stit/internal/identity"
)

type svid struct {
	cert tls.Certificate
	leaf *x509.Certificate
	id   string
}

func load(t *testing.T, dir string) (map[string]svid, *x509.CertPool) {
	t.Helper()
	pool := x509.NewCertPool()
	bundles, _ := filepath.Glob(filepath.Join(dir, "bundle.*.pem"))
	for _, b := range bundles {
		raw, err := os.ReadFile(b)
		if err != nil {
			t.Fatal(err)
		}
		pool.AppendCertsFromPEM(raw)
	}
	out := map[string]svid{}
	certs, _ := filepath.Glob(filepath.Join(dir, "svid.*.pem"))
	for _, c := range certs {
		key := c[:len(c)-len(".pem")] + ".key"
		pair, err := tls.LoadX509KeyPair(c, key)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		block, _ := pem.Decode(mustRead(t, c))
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || len(leaf.URIs) != 1 {
			t.Fatalf("%s is not an X.509-SVID: %v", c, err)
		}
		pair.Leaf = leaf
		out[leaf.URIs[0].String()] = svid{cert: pair, leaf: leaf, id: leaf.URIs[0].String()}
	}
	return out, pool
}

func mustRead(t *testing.T, p string) []byte {
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSpireIssuedIdentities(t *testing.T) {
	dir := os.Getenv("STIT_SPIRE_DIR")
	if dir == "" {
		t.Skip("set STIT_SPIRE_DIR to the SVIDs a SPIRE agent wrote (test/spire/run.sh)")
	}
	svids, pool := load(t, dir)
	control, ok1 := svids["spiffe://stit.test/control"]
	workload, ok2 := svids["spiffe://stit.test/tenant/workshop/env/production/workload/shop-web"]
	legacy, ok3 := svids["spiffe://stit.test/payments/legacy-batch"]
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("SVIDs: %v", svids)
	}

	// STIT reads SPIRE's identities the way it reads its own CA's.
	id, err := identity.FromCertificate(workload.leaf, "stit.test")
	if err != nil || id.Role != identity.RoleWorkload || id.Tenant != "workshop" || id.Environment != "production" || id.Name != "shop-web" {
		t.Fatalf("workload SVID: %+v %v", id, err)
	}
	// An identity outside STIT's scheme is no identity to STIT.
	if id, err := identity.FromCertificate(legacy.leaf, "stit.test"); err == nil {
		t.Fatalf("an SVID outside STIT's scheme was accepted as %+v", id)
	}
	// Nor is the right path in another trust domain.
	if _, err := identity.FromCertificate(workload.leaf, "other.test"); err == nil {
		t.Fatal("an SVID of trust domain stit.test was accepted for other.test")
	}

	// Mutual TLS with SPIRE-issued certificates on both sides, through
	// STIT's own TLS configuration: the control plane's listener names the
	// caller, the caller pins the control plane's identity.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, err := identity.PeerID(*r.TLS, "stit.test")
		if err != nil {
			http.Error(w, err.Error(), 403)
			return
		}
		io.WriteString(w, peer.String())
	}))
	srv.TLS = identity.ServerTLS(control.cert, pool, true)
	srv.StartTLS()
	defer srv.Close()
	call := func(cert *tls.Certificate, wantRole string) (string, error) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: identity.ClientTLS(cert, pool, "stit.test", wantRole, "")}}
		resp, err := client.Get(srv.URL)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			return "", &httpError{resp.StatusCode, string(b)}
		}
		return string(b), nil
	}
	got, err := call(&workload.cert, identity.RoleControl)
	if err != nil || got != workload.id {
		t.Fatalf("workload to control over SPIRE mTLS: %q %v", got, err)
	}
	// The caller refuses a server that is not the control plane.
	if _, err := call(&workload.cert, identity.RoleRelay); err == nil {
		t.Fatal("a client accepted the control plane as a relay")
	}
	// The control plane names, and refuses, a caller outside the scheme.
	if got, err := call(&legacy.cert, identity.RoleControl); err == nil {
		t.Fatalf("a caller outside STIT's scheme was named %q", got)
	}
}

type httpError struct {
	status int
	body   string
}

func (e *httpError) Error() string { return e.body }
