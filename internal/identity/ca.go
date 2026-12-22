package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// MaxLeafTTL bounds every issued certificate; identities are short lived and
// rotated, never long lived and revoked.
const MaxLeafTTL = 24 * time.Hour * 30

// CA is an organisation certificate authority for one trust domain.
type CA struct {
	TrustDomain string
	Cert        *x509.Certificate
	key         *ecdsa.PrivateKey
	Clock       func() time.Time
}

func (c *CA) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic("identity: entropy unavailable")
	}
	return n
}

// NewCA creates a self signed root for the trust domain.
func NewCA(trustDomain string, validity time.Duration) (*CA, error) {
	return newCA(trustDomain, "STIT CA "+trustDomain, "", validity)
}

// NewWorkloadCA creates a CA for the applications of one organisation and
// environment. Its key can be kept where certificates are issued without a
// person: it is good for no other identity (see inScope).
func NewWorkloadCA(trustDomain, tenant, environment string, validity time.Duration) (*CA, error) {
	if !validSegment(tenant) || !validSegment(environment) {
		return nil, ErrMalformedID
	}
	scope := strings.TrimSuffix(Workload(trustDomain, tenant, environment, "x").String()[len("spiffe://"+trustDomain):], "/x")
	return newCA(trustDomain, "STIT workload CA "+tenant+" "+environment, scope, validity)
}

func newCA(trustDomain, name, scope string, validity time.Duration) (*CA, error) {
	if !validSegment(trustDomain) {
		return nil, errors.New("identity: invalid trust domain")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	uri, _ := url.Parse("spiffe://" + trustDomain + scope)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"STIT"}},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{TrustDomain: trustDomain, Cert: cert, key: key}, nil
}

// CertPEM returns the CA certificate in PEM form.
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})
}

// KeyPEM returns the CA private key in PEM form. Only the enrolment service
// should ever read it.
func (c *CA) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadCA restores a CA from PEM.
func LoadCA(trustDomain string, certPEM, keyPEM []byte) (*CA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("identity: invalid PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !cert.IsCA {
		return nil, errors.New("identity: not an ECDSA CA")
	}
	return &CA{TrustDomain: trustDomain, Cert: cert, key: key}, nil
}

// Pool returns a pool containing only this CA.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Cert)
	return p
}

// Leaf is an issued certificate with its private key.
type Leaf struct {
	ID      ID
	CertPEM []byte
	KeyPEM  []byte
	TLS     tls.Certificate
}

// Issue creates a certificate for id. hosts are DNS names or IP addresses the
// holder listens on; they are needed by TLS but are not the identity.
func (c *CA) Issue(id ID, ttl time.Duration, hosts ...string) (*Leaf, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := c.now()
	der, err := c.Certify(id, &key.PublicKey, now.Add(-time.Minute), now.Add(ttl), hosts...)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	leaf := &Leaf{
		ID:      id,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
	leaf.TLS, err = tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

// Certify signs a certificate (DER) for a key somebody else holds. Whether
// they hold it is for the caller to have checked.
func (c *CA) Certify(id ID, pub crypto.PublicKey, notBefore, notAfter time.Time, hosts ...string) ([]byte, error) {
	if id.TrustDomain != c.TrustDomain {
		return nil, ErrTrustDomain
	}
	if _, err := Parse(id.String()); err != nil {
		return nil, err
	}
	if s := caScope(c.Cert); s != "" && s+"/"+id.Name != id.String() {
		return nil, ErrScope
	}
	if ttl := notAfter.Sub(notBefore); ttl <= time.Minute || ttl > MaxLeafTTL+time.Minute {
		return nil, errors.New("identity: certificate lifetime out of range")
	}
	uri, _ := url.Parse(id.String())
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: id.Role + " " + id.Name, Organization: []string{"STIT"}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:         []*url.URL{uri},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.key)
}

// WriteFiles stores the certificate, key and CA under dir with owner-only
// permissions on the key and returns the three paths.
func (l *Leaf) WriteFiles(dir, name string, caPEM []byte) (cert, key, ca string, err error) {
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	cert, key, ca = dir+"/"+name+".crt", dir+"/"+name+".key", dir+"/ca.crt"
	if err = os.WriteFile(cert, l.CertPEM, 0o644); err != nil {
		return
	}
	if err = os.WriteFile(key, l.KeyPEM, 0o600); err != nil {
		return
	}
	err = os.WriteFile(ca, caPEM, 0o644)
	return
}

// ServerTLS returns a TLS 1.3 server configuration. With requireClient the
// peer must present a certificate from the same CA; its identity is then read
// with PeerID.
func ServerTLS(leaf tls.Certificate, pool *x509.CertPool, requireClient bool, alpn ...string) *tls.Config {
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leaf},
		NextProtos:   alpn,
	}
	if requireClient {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}
	return cfg
}

// ClientTLS returns a TLS 1.3 client configuration that authenticates the
// server by chain *and* by SPIFFE identity. wantRole (and wantName, when not
// empty) must match the server's URI SAN; the host name is not checked,
// because a name is not an identity.
func ClientTLS(leaf *tls.Certificate, pool *x509.CertPool, trustDomain, wantRole, wantName string, alpn ...string) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: alpn,
		// Verification is done below against the pinned pool and the
		// expected identity instead of a DNS name.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrNoIdentity
			}
			opts := x509.VerifyOptions{Roots: pool, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			for _, c := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(c)
			}
			chains, err := cs.PeerCertificates[0].Verify(opts)
			if err != nil {
				return err
			}
			id, err := FromCertificate(cs.PeerCertificates[0], trustDomain)
			if err != nil {
				return err
			}
			if err := inScope(chains, id); err != nil {
				return err
			}
			if id.Role != wantRole || (wantName != "" && id.Name != wantName) {
				return errors.New("identity: server is " + id.String() + ", expected role " + wantRole)
			}
			return nil
		},
	}
	if leaf != nil {
		cfg.Certificates = []tls.Certificate{*leaf}
	}
	return cfg
}
