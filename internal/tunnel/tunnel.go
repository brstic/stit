// Package tunnel is the user's side of the private access path: it opens a
// flow to a named service through a relay (contracts §6.3).
package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
)

// Refused is returned when the relay or the connector did not open the flow.
type Refused struct {
	Status int
	Reason string
}

func (e *Refused) Error() string { return fmt.Sprintf("tunnel: refused (%d %s)", e.Status, e.Reason) }

// Dialer opens flows through one relay.
type Dialer struct {
	// Relay is host:port of the relay's client listener.
	Relay string
	// Pool and TrustDomain authenticate the relay by its identity.
	Pool        *x509.CertPool
	TrustDomain string
	// Timeout bounds connecting and the wait for the answer.
	Timeout time.Duration
	// Clock stamps proofs.
	Clock func() time.Time
}

// Conn is an open flow. CloseWrite ends the user's direction only.
type Conn struct {
	*tls.Conn
	r    *bufio.Reader
	Flow string
}

func (c *Conn) Read(p []byte) (int, error) { return c.r.Read(p) }

// keyCertificate wraps the key of the grant for the TLS handshake. Nobody
// vouches for the certificate and nothing in it is believed but the key: the
// relay compares that with the one the grant is bound to.
func keyCertificate(key ed25519.PrivateKey, now time.Time) (*tls.Certificate, error) {
	t := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Dial opens a flow to service using a grant and the key it is bound to. A
// fresh proof is made for every flow.
func (d *Dialer) Dial(ctx context.Context, service, grantCompact, audience string, key ed25519.PrivateKey) (*Conn, error) {
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	now := time.Now()
	if d.Clock != nil {
		now = d.Clock()
	}
	proof, err := grant.Prove(grantCompact, audience, key, now)
	if err != nil {
		return nil, err
	}
	var nd net.Dialer
	raw, err := nd.DialContext(ctx, "tcp", d.Relay)
	if err != nil {
		return nil, err
	}
	cert, err := keyCertificate(key, now)
	if err != nil {
		raw.Close()
		return nil, err
	}
	tc := tls.Client(raw, identity.ClientTLS(cert, d.Pool, d.TrustDomain, identity.RoleRelay, "", "http/1.1"))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	tc.SetDeadline(deadline)
	if _, err := io.WriteString(tc, "CONNECT "+service+":443 HTTP/1.1\r\nHost: "+service+":443\r\nStit-Grant: "+grantCompact+"\r\nStit-Proof: "+proof+"\r\n\r\n"); err != nil {
		tc.Close()
		return nil, err
	}
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		tc.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		tc.Close()
		return nil, &Refused{Status: resp.StatusCode, Reason: resp.Header.Get("Stit-Reason")}
	}
	tc.SetDeadline(time.Time{})
	return &Conn{Conn: tc, r: br, Flow: resp.Header.Get("Stit-Flow")}, nil
}
