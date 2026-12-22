package control

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// KeyAttestation says which keys are hardware keys by the word of their
// maker, not by their own: a program can claim to be a key that cannot be
// copied. A maker signs with a certificate that names the model, and STIT
// trusts the makers and models listed here and no others.
type KeyAttestation struct {
	roots  *x509.CertPool
	models map[string]string // AAGUID in hexadecimal -> name
}

// ParseAAGUID reads the identifier of a model of authenticators, written as a
// UUID.
func ParseAAGUID(s string) (string, error) {
	h := strings.ToLower(strings.ReplaceAll(s, "-", ""))
	if b, err := hex.DecodeString(h); err != nil || len(b) != 16 {
		return "", fmt.Errorf("%q is not an AAGUID", s)
	}
	if strings.Trim(h, "0") == "" {
		return "", errors.New("the AAGUID of zeros stands for every key that names no model")
	}
	return h, nil
}

// NewKeyAttestation takes the makers' certificates, each of which is trusted
// by itself, and the models by AAGUID.
func NewKeyAttestation(rootsPEM []byte, models map[string]string) (*KeyAttestation, error) {
	a := &KeyAttestation{roots: x509.NewCertPool(), models: map[string]string{}}
	n := 0
	for rest := rootsPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the makers' certificates: %w", err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("the makers' certificates: %q is not a CA", cert.Subject.CommonName)
		}
		a.roots.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("the makers' certificates: no certificate in PEM")
	}
	if len(models) == 0 {
		return nil, errors.New("no model of keys is listed")
	}
	for id, name := range models {
		h, err := ParseAAGUID(id)
		if err != nil {
			return nil, err
		}
		a.models[h] = name
	}
	return a, nil
}

// oidAAGUID is id-fido-gen-ce-aaguid, the model an attestation certificate is
// for.
var oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

// vouched reports whether a maker listed here vouches for the key just
// registered. The library has verified the signature over the registration
// with the first certificate, but not who issued that certificate.
func (a *KeyAttestation) vouched(p *protocol.ParsedCredentialCreationData, cred *webauthn.Credential, now time.Time) bool {
	att := p.Response.AttestationObject
	if att.Format != string(protocol.AttestationFormatPacked) {
		return false
	}
	x5c, _ := att.AttStatement["x5c"].([]any)
	return a.chain(x5c, cred.Authenticator.AAGUID, now)
}

func (a *KeyAttestation) chain(x5c []any, aaguid []byte, now time.Time) bool {
	if len(x5c) == 0 || len(x5c) > 8 {
		return false // the key speaks for itself
	}
	var leaf *x509.Certificate
	between := x509.NewCertPool()
	for i, x := range x5c {
		raw, _ := x.([]byte)
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return false
		}
		if i == 0 {
			leaf = cert
		} else {
			between.AddCert(cert)
		}
	}
	// One maker's certificate signs many models: the certificate has to say
	// which one it is for.
	named := false
	for _, e := range leaf.Extensions {
		var id []byte
		if e.Id.Equal(oidAAGUID) {
			rest, err := asn1.Unmarshal(e.Value, &id)
			named = err == nil && len(rest) == 0 && bytes.Equal(id, aaguid)
		}
	}
	if !named || leaf.IsCA {
		return false
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: a.roots, Intermediates: between, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

// model is the name of the key's model, if that is still listed.
func (a *KeyAttestation) model(p storedPasskey) (string, bool) {
	if !p.Attested {
		return "", false
	}
	name, ok := a.models[hex.EncodeToString(p.Credential.Authenticator.AAGUID)]
	return name, ok
}
