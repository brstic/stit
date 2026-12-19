// Package dsse is the signing envelope shared by policy bundles and
// revocation notices: a payload, its type, and signatures over the DSSE
// pre-authentication encoding (which binds the type into the signature so a
// payload signed for one purpose cannot be replayed as another).
package dsse

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"

	"github.com/brstic/stit/internal/canon"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/strictjson"
)

var (
	ErrMalformed = errors.New("dsse: malformed envelope")
	ErrSignature = errors.New("dsse: invalid signature from a trusted signer")
	ErrThreshold = errors.New("dsse: not enough trusted signatures")
	ErrType      = errors.New("dsse: unexpected payload type")
)

// Signature is one signer's signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is the wire and at-rest form.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// TrustRoot is a set of pinned signer keys and the number of distinct signers
// required.
type TrustRoot struct {
	Keys      map[string]ed25519.PublicKey
	Threshold int
}

// PAE is the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " " + string(payload))
}

// New wraps a payload in an unsigned envelope.
func New(payloadType string, payload []byte) *Envelope {
	return &Envelope{PayloadType: payloadType, Payload: jose.B64(payload), Signatures: []Signature{}}
}

// Sign appends one signature; a key id may sign only once.
func (e *Envelope) Sign(keyID string, key crypto.Signer) error {
	payload, err := jose.UnB64(e.Payload)
	if err != nil {
		return ErrMalformed
	}
	for _, s := range e.Signatures {
		if s.KeyID == keyID {
			return fmt.Errorf("dsse: %s already signed", keyID)
		}
	}
	sig, err := jose.SignBytes(key, PAE(e.PayloadType, payload))
	if err != nil {
		return err
	}
	e.Signatures = append(e.Signatures, Signature{KeyID: keyID, Sig: jose.B64(sig)})
	return nil
}

// Hash identifies the exact signed content ("sha256:<hex>" over the PAE).
func (e *Envelope) Hash() string {
	payload, _ := jose.UnB64(e.Payload)
	return "sha256:" + canon.HashBytes(PAE(e.PayloadType, payload))
}

// Marshal serialises the envelope.
func (e *Envelope) Marshal() []byte {
	b, _ := jsonMarshal(e)
	return b
}

// Parse decodes an envelope strictly.
func Parse(raw []byte) (*Envelope, error) {
	var e Envelope
	if err := strictjson.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return &e, nil
}

// Verify returns the payload if at least root.Threshold distinct trusted
// signers signed it. Signatures by unknown keys are ignored; a bad signature
// under a trusted key id is always fatal.
func (e *Envelope) Verify(wantType string, root TrustRoot) ([]byte, error) {
	if e.PayloadType != wantType {
		return nil, ErrType
	}
	payload, err := jose.UnB64(e.Payload)
	if err != nil {
		return nil, ErrMalformed
	}
	if root.Threshold < 1 {
		return nil, ErrThreshold
	}
	msg := PAE(e.PayloadType, payload)
	valid := map[string]struct{}{}
	for _, s := range e.Signatures {
		key, known := root.Keys[s.KeyID]
		if !known {
			continue
		}
		sig, err := jose.UnB64(s.Sig)
		if err != nil || !ed25519.Verify(key, msg, sig) {
			return nil, fmt.Errorf("%w: %s", ErrSignature, s.KeyID)
		}
		// Signers are counted by key, not by name: one key registered under
		// two ids is still one signer.
		valid[string(key)] = struct{}{}
	}
	if len(valid) < root.Threshold {
		return nil, fmt.Errorf("%w: %d of %d", ErrThreshold, len(valid), root.Threshold)
	}
	return payload, nil
}
