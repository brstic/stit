// Package keys manages the signing keys of the platform. Every purpose has
// its own key: a key that signs grants cannot sign a policy bundle, and the
// second bundle key lives with the independent signer, not with the control
// plane.
package keys

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/private"
)

// Purposes.
const (
	Grant      = "grant"
	Lease      = "lease"
	Revocation = "revocation"
	Bundle     = "bundle"  // the control plane's release key
	Cosign     = "cosign"  // the independent signer's key
	Audit      = "audit"   // audit checkpoints
	Entitle    = "entitle" // the licence signer
)

// Key is one signing key.
type Key struct {
	ID      string
	Purpose string
	// Private is the key held in this process. Remote, when set, signs
	// instead (a key management service) and Private is empty.
	Private ed25519.PrivateKey
	Remote  crypto.Signer
}

// Public returns the public half.
func (k *Key) Public() ed25519.PublicKey { return k.Signer().Public().(ed25519.PublicKey) }

// Generate creates a key. The id carries the purpose and a short fingerprint
// so rotated keys never share an id.
func Generate(purpose string) (*Key, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{ID: purpose + "-" + jose.Thumbprint(pub)[:10], Purpose: purpose, Private: priv}, nil
}

// FromSeed derives a key deterministically. Only tests use it.
func FromSeed(purpose string, seed byte) *Key {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(s)
	return &Key{ID: purpose + "-" + jose.Thumbprint(priv.Public().(ed25519.PublicKey))[:10], Purpose: purpose, Private: priv}
}

type keyFile struct {
	ID      string `json:"id"`
	Purpose string `json:"purpose"`
	Seed    string `json:"seed"`
}

// Save writes the key to dir/<purpose>.key with mode 0600.
func (k *Key) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(keyFile{ID: k.ID, Purpose: k.Purpose, Seed: jose.B64(k.Private.Seed())}, "", "  ")
	return private.Write(filepath.Join(dir, k.Purpose+".key"), append(raw, '\n'), os.O_TRUNC)
}

// Load reads dir/<purpose>.key. A key file that others can read is refused.
func Load(dir, purpose string) (*Key, error) {
	p := filepath.Join(dir, purpose+".key")
	if err := private.Check(p); err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var f keyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	seed, err := jose.UnB64(f.Seed)
	if err != nil || len(seed) != ed25519.SeedSize || f.Purpose != purpose || f.ID == "" {
		return nil, errors.New("keys: malformed key file " + p)
	}
	return &Key{ID: f.ID, Purpose: f.Purpose, Private: ed25519.NewKeyFromSeed(seed)}, nil
}

// LoadOrGenerate loads the key of a purpose, creating it on first use.
func LoadOrGenerate(dir, purpose string) (*Key, error) {
	k, err := Load(dir, purpose)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if k, err = Generate(purpose); err != nil {
		return nil, err
	}
	return k, k.Save(dir)
}

// Trust is the public material an enforcement point pins. It is distributed
// out of band (installation), never through the channel it protects.
type Trust struct {
	TrustDomain string `json:"trustDomain"`
	// Issuer is the grant issuer id bound to the grant keys.
	Issuer string `json:"issuer"`
	// Grant, Lease, Revocation, Bundle and Entitle map key id to public key
	// (base64url).
	Grant           map[string]string `json:"grant"`
	Lease           map[string]string `json:"lease"`
	Revocation      map[string]string `json:"revocation"`
	Bundle          map[string]string `json:"bundle"`
	BundleThreshold int               `json:"bundleThreshold"`
	Audit           map[string]string `json:"audit,omitempty"`
	Entitle         map[string]string `json:"entitle,omitempty"`
	// CA is the PEM certificate of the organisation CA.
	CA string `json:"ca,omitempty"`
}

func pubMap(ks ...*Key) map[string]string {
	m := map[string]string{}
	for _, k := range ks {
		if k != nil {
			m[k.ID] = jose.B64(k.Public())
		}
	}
	return m
}

// Publics decodes public halves written as in the trust file.
func Publics(m map[string]string) (map[string]ed25519.PublicKey, error) { return decode(m) }

func decode(m map[string]string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for id, v := range m {
		b, err := jose.UnB64(v)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("keys: bad public key %q", id)
		}
		out[id] = ed25519.PublicKey(b)
	}
	return out, nil
}

// NewTrust assembles the trust material from the public halves.
func NewTrust(trustDomain, issuer string, grantKey, leaseKey, revocationKey, bundleKey, cosignKey *Key) *Trust {
	t := &Trust{
		TrustDomain: trustDomain, Issuer: issuer,
		Grant: pubMap(grantKey), Lease: pubMap(leaseKey), Revocation: pubMap(revocationKey),
		Bundle: pubMap(bundleKey, cosignKey),
	}
	t.BundleThreshold = len(t.Bundle)
	return t
}

// GrantKeys returns the pinned grant keys in the form the verifier takes.
func (t *Trust) GrantKeys() (map[string]grant.TrustedKey, error) {
	m, err := decode(t.Grant)
	if err != nil {
		return nil, err
	}
	out := map[string]grant.TrustedKey{}
	for id, k := range m {
		out[id] = grant.TrustedKey{Issuer: t.Issuer, Key: k}
	}
	return out, nil
}

// LeaseKeys returns the pinned lease keys.
func (t *Trust) LeaseKeys() (map[string]ed25519.PublicKey, error) { return decode(t.Lease) }

// EntitleKeys returns the pinned entitlement keys.
func (t *Trust) EntitleKeys() (map[string]ed25519.PublicKey, error) { return decode(t.Entitle) }

// BundleRoot returns the trust root of policy bundles.
func (t *Trust) BundleRoot() (dsse.TrustRoot, error) {
	m, err := decode(t.Bundle)
	if err != nil {
		return dsse.TrustRoot{}, err
	}
	if t.BundleThreshold < 1 || t.BundleThreshold > len(m) {
		return dsse.TrustRoot{}, errors.New("keys: bundle threshold out of range")
	}
	return dsse.TrustRoot{Keys: m, Threshold: t.BundleThreshold}, nil
}

// RevocationRoot returns the trust root of revocation notices.
func (t *Trust) RevocationRoot() (dsse.TrustRoot, error) {
	m, err := decode(t.Revocation)
	if err != nil {
		return dsse.TrustRoot{}, err
	}
	return dsse.TrustRoot{Keys: m, Threshold: 1}, nil
}

// AuditRoot returns the trust root of audit checkpoints.
func (t *Trust) AuditRoot() (dsse.TrustRoot, error) {
	m, err := decode(t.Audit)
	if err != nil {
		return dsse.TrustRoot{}, err
	}
	return dsse.TrustRoot{Keys: m, Threshold: 1}, nil
}

// LoadTrust reads a trust file.
func LoadTrust(path string) (*Trust, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t Trust
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// Save writes the trust file.
func (t *Trust) Save(path string) error {
	raw, _ := json.MarshalIndent(t, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}
