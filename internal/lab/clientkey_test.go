package lab

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
)

// A genuine grant with a genuine, unused proof opens nothing on a TLS
// connection that is not made with the key of the grant.
func TestTheConnectionIsBoundToTheKeyOfTheGrant(t *testing.T) {
	l, _ := startWith(t, Options{}, 1)
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	try := func(key ed25519.PrivateKey) (int, string) {
		t.Helper()
		var cert *tls.Certificate
		if key != nil {
			tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			cert = &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		}
		proof, err := grant.Prove(s.Grant, s.Audience, s.Key, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.Dial("tcp", l.Relays[0].ClientAddr, identity.ClientTLS(cert, l.CA.Pool(), TrustDomain, identity.RoleRelay, "", "http/1.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "CONNECT orders-db:443 HTTP/1.1\r\nHost: orders-db:443\r\nStit-Grant: "+s.Grant+"\r\nStit-Proof: "+proof+"\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header.Get("Stit-Reason")
	}
	before := total(l)
	if code, reason := try(nil); code != 403 || reason != "client_certificate_required" {
		t.Errorf("without a certificate: %d %s", code, reason)
	}
	if code, reason := try(other); code != 403 || reason != "client_key_mismatch" {
		t.Errorf("with somebody else's key: %d %s", code, reason)
	}
	if n := total(l); n != before {
		t.Errorf("the service was reached %d times", n-before)
	}
	if code, reason := try(s.Key); code != 200 {
		t.Errorf("with the key of the grant: %d %s", code, reason)
	}
}
