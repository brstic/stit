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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/h2connect"
	"github.com/brstic/stit/internal/identity"
)

// Refused is returned when the relay or the connector did not open the flow.
type Refused struct {
	Status int
	Reason string
}

func (e *Refused) Error() string { return fmt.Sprintf("tunnel: refused (%d %s)", e.Status, e.Reason) }

// Dialer opens flows through one relay. Flows of one key share a connection
// while there is one, if the relay speaks HTTP/2.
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
	// HTTP1 keeps to HTTP/1.1, with a connection for every flow.
	HTTP1 bool

	mu     sync.Mutex
	shared map[string]*h2connect.Conn // by public key
}

// Conn is an open flow. CloseWrite ends the user's direction only.
type Conn struct {
	duplex
	r    io.Reader
	Flow string
}

type duplex interface {
	net.Conn
	CloseWrite() error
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
	headers := http.Header{"Stit-Grant": {grantCompact}, "Stit-Proof": {proof}}
	d.mu.Lock()
	known := d.shared[string(key.Public().(ed25519.PublicKey))]
	d.mu.Unlock()
	if known != nil && !known.Alive(aliveWait) {
		// Its flows may recover; new ones do not wait for that.
		d.forget(string(key.Public().(ed25519.PublicKey)), known)
		known = nil
	}
	if known != nil {
		c, err := open(ctx, known, service, headers)
		if !errors.Is(err, h2connect.ErrUnavailable) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return c, err
		}
		// Full or gone: another connection, and a proof not used before.
		if proof, err = grant.Prove(grantCompact, audience, key, now); err != nil {
			return nil, err
		}
		headers.Set("Stit-Proof", proof)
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
	protocols := []string{"h2", "http/1.1"}
	if d.HTTP1 {
		protocols = protocols[1:]
	}
	tc := tls.Client(raw, identity.ClientTLS(cert, d.Pool, d.TrustDomain, identity.RoleRelay, "", protocols...))
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if tc.ConnectionState().NegotiatedProtocol == "h2" {
		tc.SetWriteDeadline(deadline)
		id := string(key.Public().(ed25519.PublicKey))
		// Under the lock, so that a connection that ends at once is not
		// remembered after it was forgotten.
		d.mu.Lock()
		var h *h2connect.Conn
		h, err = h2connect.NewClient(tc, func() {
			d.mu.Lock()
			ended := h
			d.mu.Unlock()
			d.forget(id, ended)
		})
		if err != nil {
			d.mu.Unlock()
			tc.Close()
			return nil, err
		}
		if d.shared == nil {
			d.shared = map[string]*h2connect.Conn{}
		}
		d.shared[id] = h
		d.mu.Unlock()
		// Without a flow the connection ends by itself.
		return open(ctx, h, service, headers)
	}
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
	return &Conn{duplex: tc, r: br, Flow: resp.Header.Get("Stit-Flow")}, nil
}

// aliveWait bounds the check of a connection that has been silent.
const aliveWait = 3 * time.Second

// forget keeps new flows away from a connection.
func (d *Dialer) forget(id string, h *h2connect.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shared[id] == h {
		delete(d.shared, id)
	}
}

func open(ctx context.Context, h *h2connect.Conn, service string, headers http.Header) (*Conn, error) {
	s, status, answer, err := h.Connect(ctx, service+":443", headers)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, &Refused{Status: status, Reason: answer.Get("Stit-Reason")}
	}
	return &Conn{duplex: s, r: s, Flow: answer.Get("Stit-Flow")}, nil
}
