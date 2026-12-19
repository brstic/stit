package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/jose"
)

// Signer returns what signs with the key: the private key in memory, or the
// remote signer the key lives behind.
func (k *Key) Signer() crypto.Signer {
	if k.Remote != nil {
		return k.Remote
	}
	return k.Private
}

// VaultTransit signs with an Ed25519 key kept by HashiCorp Vault's (or
// OpenBao's) transit secrets engine. The private key never leaves Vault;
// the process holds a token that may only call sign on that key.
type VaultTransit struct {
	// Address is Vault's base URL, Mount the transit mount ("transit"),
	// Name the key's name.
	Address string
	Mount   string
	Name    string
	// Token is a Vault token whose policy allows update on
	// <mount>/sign/<name> and read on <mount>/keys/<name>.
	Token  string
	Client *http.Client

	pub ed25519.PublicKey
}

func (v *VaultTransit) url(path string) string {
	mount := v.Mount
	if mount == "" {
		mount = "transit"
	}
	return strings.TrimSuffix(v.Address, "/") + "/v1/" + mount + "/" + path + "/" + v.Name
}

func (v *VaultTransit) call(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.url(path), rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		// Vault's errors name the problem, never the key material.
		var e struct {
			Errors []string `json:"errors"`
		}
		json.Unmarshal(raw, &e)
		return fmt.Errorf("vault: %s %s answered %d: %s", method, path, resp.StatusCode, strings.Join(e.Errors, "; "))
	}
	return json.Unmarshal(raw, out)
}

// Open reads the key's public half (latest version) and checks that it is
// an Ed25519 key.
func (v *VaultTransit) Open(ctx context.Context) error {
	var out struct {
		Data struct {
			Type          string `json:"type"`
			LatestVersion int    `json:"latest_version"`
			Keys          map[string]struct {
				PublicKey string `json:"public_key"`
			} `json:"keys"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodGet, "keys", nil, &out); err != nil {
		return err
	}
	if out.Data.Type != "ed25519" {
		return fmt.Errorf("vault: key %s is %q, not ed25519", v.Name, out.Data.Type)
	}
	k, ok := out.Data.Keys[strconv.Itoa(out.Data.LatestVersion)]
	if !ok {
		return fmt.Errorf("vault: key %s has no version %d", v.Name, out.Data.LatestVersion)
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("vault: key %s has no usable public key", v.Name)
	}
	v.pub = ed25519.PublicKey(pub)
	return nil
}

// Public implements crypto.Signer.
func (v *VaultTransit) Public() crypto.PublicKey { return v.pub }

// Sign implements crypto.Signer: a pure Ed25519 signature over msg.
func (v *VaultTransit) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("vault: ed25519 signs the message itself, not a digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodPost, "sign", map[string]any{"input": base64.StdEncoding.EncodeToString(msg)}, &out); err != nil {
		return nil, err
	}
	// "vault:v<version>:<base64>"
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, errors.New("vault: unexpected signature format")
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("vault: malformed signature")
	}
	if !ed25519.Verify(v.pub, msg, sig) {
		// A rotated key in Vault signs with a version this process did not
		// read: refuse rather than publish what verifiers will reject.
		return nil, errors.New("vault: the signature does not match the key read at start (was the key rotated?)")
	}
	return sig, nil
}

// FromVault returns a key of purpose whose private half stays in Vault. Its
// id is derived from the public key the same way as for generated keys.
func FromVault(ctx context.Context, v *VaultTransit, purpose string) (*Key, error) {
	if err := v.Open(ctx); err != nil {
		return nil, err
	}
	return &Key{ID: purpose + "-" + jose.Thumbprint(v.pub)[:10], Purpose: purpose, Remote: v}, nil
}
