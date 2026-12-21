package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/brstic/stit/internal/jose"
)

// HSMKey signs with an Ed25519 key kept in a PKCS#11 device, through the
// stit-hsm process on the same host (contracts, "Keys in an HSM"). The
// device's library and PIN stay in that process; this one holds only a Unix
// socket that stit-hsm serves to configured users.
type HSMKey struct {
	Socket string
	Name   string

	client *http.Client
	pub    ed25519.PublicKey
}

func (h *HSMKey) call(ctx context.Context, method, path string, body, out any) error {
	if h.client == nil {
		h.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", h.Socket)
			},
		}}
	}
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://stit-hsm/v1/keys/"+url.PathEscape(h.Name)+path, rd)
	if err != nil {
		return err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return fmt.Errorf("hsm: key %s: %d %s", h.Name, resp.StatusCode, e.Error)
	}
	return json.Unmarshal(raw, out)
}

// Public implements crypto.Signer.
func (h *HSMKey) Public() crypto.PublicKey { return h.pub }

// Sign implements crypto.Signer: a pure Ed25519 signature over msg.
func (h *HSMKey) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("hsm: ed25519 signs the message itself, not a digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var out struct {
		Signature string `json:"signature"`
	}
	if err := h.call(ctx, http.MethodPost, "/sign", map[string]string{"message": jose.B64(msg)}, &out); err != nil {
		return nil, err
	}
	sig, err := jose.UnB64(out.Signature)
	if err != nil || !ed25519.Verify(h.pub, msg, sig) {
		return nil, errors.New("hsm: the signature does not match the key read at start (was the key replaced?)")
	}
	return sig, nil
}

// FromHSM returns a key of purpose whose private half stays in the device.
// Its id is derived from the public key as for generated keys.
func FromHSM(ctx context.Context, h *HSMKey, purpose string) (*Key, error) {
	var out struct {
		PublicKey string `json:"publicKey"`
	}
	if err := h.call(ctx, http.MethodGet, "", nil, &out); err != nil {
		return nil, err
	}
	pub, err := jose.UnB64(out.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("hsm: key %s has no usable public key", h.Name)
	}
	h.pub = pub
	return &Key{ID: purpose + "-" + jose.Thumbprint(h.pub)[:10], Purpose: purpose, Remote: h}, nil
}

// PublicFile is the public half of a key as its holder hands it to whoever
// writes the trust file.
type PublicFile struct {
	ID        string `json:"id"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"publicKey"`
}

// PublicOf describes the public half of k.
func PublicOf(k *Key) PublicFile {
	return PublicFile{ID: k.ID, Purpose: k.Purpose, PublicKey: jose.B64(k.Public())}
}

// TrustFrom builds a trust file from public halves: exactly one key each for
// grant, lease, revocation, bundle, audit and cosign, optionally entitle.
func TrustFrom(trustDomain, issuer string, files []PublicFile) (*Trust, error) {
	by := map[string]map[string]string{}
	for _, f := range files {
		pub, err := jose.UnB64(f.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || f.ID != f.Purpose+"-"+jose.Thumbprint(ed25519.PublicKey(pub))[:10] {
			return nil, fmt.Errorf("keys: the id of %s key %q does not belong to its public key", f.Purpose, f.ID)
		}
		if by[f.Purpose] == nil {
			by[f.Purpose] = map[string]string{}
		} else if f.Purpose == Bundle || f.Purpose == Cosign {
			// Two signatures are required, one from each side. With two keys
			// of one side pinned, that side could give both.
			return nil, fmt.Errorf("keys: more than one %s key", f.Purpose)
		}
		by[f.Purpose][f.ID] = f.PublicKey
	}
	for _, p := range []string{Grant, Lease, Revocation, Bundle, Audit, Cosign} {
		if by[p] == nil {
			return nil, fmt.Errorf("keys: no %s key", p)
		}
	}
	t := &Trust{TrustDomain: trustDomain, Issuer: issuer, Grant: by[Grant], Lease: by[Lease], Revocation: by[Revocation], Audit: by[Audit], Entitle: by[Entitle], Bundle: map[string]string{}}
	for _, p := range []string{Bundle, Cosign} {
		for id, k := range by[p] {
			t.Bundle[id] = k
		}
	}
	t.BundleThreshold = len(t.Bundle)
	if t.BundleThreshold != 2 {
		return nil, errors.New("keys: the bundle and cosign keys must differ")
	}
	return t, nil
}
