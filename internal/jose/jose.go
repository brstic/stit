// Package jose implements the one JWS profile STIT uses: compact
// serialization, EdDSA (Ed25519) only, strict headers. There is deliberately
// no algorithm negotiation: the algorithm list is explicit and has one entry,
// keys are selected by the verifier from its own trust store and a token can
// never point the verifier at a key URL.
package jose

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"filippo.io/edwards25519"

	"github.com/brstic/stit/internal/strictjson"
)

// AlgEdDSA is the only accepted signature algorithm.
const AlgEdDSA = "EdDSA"

// MaxTokenBytes bounds the size of any compact token accepted from a peer.
const MaxTokenBytes = 8 << 10

var (
	ErrMalformed = errors.New("jose: malformed token")
	ErrAlgorithm = errors.New("jose: algorithm not allowed")
	ErrType      = errors.New("jose: unexpected token type")
	ErrSignature = errors.New("jose: signature verification failed")
	ErrKey       = errors.New("jose: invalid key")
)

var b64 = base64.RawURLEncoding.Strict()

// B64 encodes bytes as unpadded base64url.
func B64(b []byte) string { return b64.EncodeToString(b) }

// UnB64 decodes strict unpadded base64url.
//
// The standard decoder skips carriage returns and line feeds, which would let
// one value have many spellings; they are refused here.
func UnB64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, base64.CorruptInputError(0)
	}
	return b64.DecodeString(s)
}

// JWK is an Ed25519 public key in JWK form (RFC 8037).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// NewJWK wraps a public key.
func NewJWK(pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: B64(pub)}
}

// Key returns the Ed25519 public key or an error if the JWK is anything else.
func (j JWK) Key() (ed25519.PublicKey, error) {
	if j.Kty != "OKP" || j.Crv != "Ed25519" {
		return nil, ErrKey
	}
	raw, err := UnB64(j.X)
	if err != nil || len(raw) != ed25519.PublicKeySize || !SoundKey(raw) {
		return nil, ErrKey
	}
	return ed25519.PublicKey(raw), nil
}

// SoundKey reports whether pub is a canonically encoded point that is not of
// small order. A small-order key makes one signature valid for many
// messages, so a key supplied by the other side is only accepted when it
// passes this check.
func SoundKey(pub []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil || !bytes.Equal(p.Bytes(), pub) {
		return false
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) != 1
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url encoded.
func (j JWK) Thumbprint() string {
	// Members in lexicographic order, no whitespace, per RFC 7638 §3.
	canonical := `{"crv":"` + j.Crv + `","kty":"` + j.Kty + `","x":"` + j.X + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return B64(sum[:])
}

// Thumbprint returns the thumbprint of a raw public key.
func Thumbprint(pub ed25519.PublicKey) string { return NewJWK(pub).Thumbprint() }

// Header is the complete set of header parameters STIT understands. Any other
// parameter (jku, x5u, crit, ...) makes the token invalid.
type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
	JWK *JWK   `json:"jwk,omitempty"`
}

// Token is a parsed but not yet verified compact JWS.
type Token struct {
	Header       Header
	Payload      []byte
	Signature    []byte
	signingInput string
}

// Sign produces a compact JWS over payload. priv is an Ed25519 key held in
// memory (ed25519.PrivateKey) or elsewhere (a key management service).
func Sign(h Header, payload []byte, priv crypto.Signer) (string, error) {
	if h.Alg == "" {
		h.Alg = AlgEdDSA
	}
	if h.Alg != AlgEdDSA {
		return "", ErrAlgorithm
	}
	if !IsEd25519(priv) {
		return "", ErrKey
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	input := B64(hb) + "." + B64(payload)
	sig, err := SignBytes(priv, []byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + B64(sig), nil
}

// IsEd25519 reports whether s signs with an Ed25519 key.
func IsEd25519(s crypto.Signer) bool {
	if s == nil {
		return false
	}
	if k, ok := s.(ed25519.PrivateKey); ok {
		return len(k) == ed25519.PrivateKeySize
	}
	pub, ok := s.Public().(ed25519.PublicKey)
	return ok && len(pub) == ed25519.PublicKeySize
}

// SignBytes signs msg with an Ed25519 signer (pure Ed25519, no prehash) and
// checks the signature against the signer's public key, so a remote signer
// that answers with something else is caught here, not at the verifier.
func SignBytes(s crypto.Signer, msg []byte) ([]byte, error) {
	if !IsEd25519(s) {
		return nil, ErrKey
	}
	if k, ok := s.(ed25519.PrivateKey); ok {
		return ed25519.Sign(k, msg), nil
	}
	sig, err := s.Sign(nil, msg, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(s.Public().(ed25519.PublicKey), msg, sig) {
		return nil, ErrKey
	}
	return sig, nil
}

// Parse splits and strictly decodes a compact JWS without verifying it.
// wantTyp must match the typ header exactly, which keeps a token minted for
// one purpose from being replayed as another.
func Parse(compact, wantTyp string) (*Token, error) {
	if len(compact) == 0 || len(compact) > MaxTokenBytes {
		return nil, ErrMalformed
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return nil, ErrMalformed
	}
	hb, err := UnB64(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	var h Header
	if err := strictjson.Unmarshal(hb, &h); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	if h.Alg != AlgEdDSA {
		return nil, ErrAlgorithm
	}
	if h.Typ != wantTyp {
		return nil, ErrType
	}
	payload, err := UnB64(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := UnB64(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrMalformed
	}
	return &Token{Header: h, Payload: payload, Signature: sig, signingInput: parts[0] + "." + parts[1]}, nil
}

// Verify checks the signature with a key chosen by the caller.
func (t *Token) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrKey
	}
	if !ed25519.Verify(pub, []byte(t.signingInput), t.Signature) {
		return ErrSignature
	}
	return nil
}

// Hash returns base64url(SHA-256(compact)), used to bind a proof to a token.
func Hash(compact string) string {
	sum := sha256.Sum256([]byte(compact))
	return B64(sum[:])
}
