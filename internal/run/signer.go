package run

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/signer"
)

func decodePublic(id, v string) (ed25519.PublicKey, error) {
	b, err := jose.UnB64(v)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %q is not 32 bytes of base64url", id)
	}
	return ed25519.PublicKey(b), nil
}

func decodePublicMap(m map[string]string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for id, v := range m {
		k, err := decodePublic(id, v)
		if err != nil {
			return nil, err
		}
		out[id] = k
	}
	return out, nil
}

// NewSigner builds the cosigner from its configuration.
func NewSigner(cfg *config.Signer) (*signer.Signer, error) {
	key, err := loadKey(cfg.Vault, cfg.HSM, cfg.KeyDir, keys.Cosign)
	if err != nil {
		return nil, fmt.Errorf("cosign key: %w (create it with `stit keys generate`)", err)
	}
	ctl, err := keyMap(cfg.ControlKeys, cfg.ControlKeysFile)
	if err != nil {
		return nil, fmt.Errorf("controlKeys: %w", err)
	}
	control, err := decodePublicMap(ctl)
	if err != nil {
		return nil, fmt.Errorf("controlKeys: %w", err)
	}
	if _, clash := control[key.ID]; clash {
		return nil, errors.New("controlKeys contains the signer's own key: the two signatures must come from different keys")
	}
	names := map[string][]string{}
	if cfg.ApproversFile != "" {
		if err := readStructured(cfg.ApproversFile, &names); err != nil {
			return nil, err
		}
	}
	for who, ks := range cfg.Approvers {
		names[who] = append(names[who], ks...)
	}
	approvers := map[string][]ed25519.PublicKey{}
	for who, ks := range names {
		for _, v := range ks {
			k, err := decodePublic("approver "+who, v)
			if err != nil {
				return nil, err
			}
			approvers[who] = append(approvers[who], k)
		}
	}
	if cfg.Approvals() > 0 && len(approvers) < cfg.Approvals() {
		return nil, fmt.Errorf("minApprovals is %d but only %d approvers have keys", cfg.Approvals(), len(approvers))
	}
	return &signer.Signer{Key: key, Control: control, Approvers: approvers, MinApprovals: cfg.Approvals(), RequireTests: cfg.RequireTests,
		MaxValidity: cfg.MaxValidity.D(), StatePath: cfg.StatePath}, nil
}

// SignerOptions are the command line switches of stit-signer.
type SignerOptions struct {
	// Dev accepts minApprovals: 0 and a state kept in memory.
	Dev bool
}

// Signer runs the independent cosigner until ctx ends. Only the control
// plane's certificate is admitted.
func Signer(ctx context.Context, cfg *config.Signer, opt SignerOptions, log *slog.Logger) error {
	if err := cfg.Validate(opt.Dev); err != nil {
		return err
	}
	s, err := NewSigner(cfg)
	if err != nil {
		return err
	}
	pool, err := LoadPool(cfg.TLS.CA)
	if err != nil {
		return err
	}
	leaf, err := LoadKeypair(cfg.TLS)
	if err != nil {
		return err
	}
	leaf.Log = log
	id, err := leaf.ID(cfg.TrustDomain)
	if err != nil || id.Role != identity.RoleSigner {
		return fmt.Errorf("tls.cert must carry spiffe://%s/signer/<name>", cfg.TrustDomain)
	}
	if s.MinApprovals == 0 {
		log.Warn("INSECURE: minApprovals is 0, bundles are cosigned without verified approvals")
	}
	if s.StatePath == "" {
		log.Warn("INSECURE: statePath is empty, the memory of signed revisions is lost on restart")
	}
	ln, err := Listen(cfg.Listen)
	if err != nil {
		return err
	}
	g := NewGroup(ctx, log)
	onlyControl := RequirePeer(cfg.TrustDomain, func(p identity.ID) bool { return p.Role == identity.RoleControl }, s.Handler())
	g.Serve("cosign", &http.Server{
		Handler:     AccessLog(log, cfg.TrustDomain, onlyControl),
		TLSConfig:   ServerTLS(leaf, pool, true, "h2", "http/1.1"),
		ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
	}, ln)
	if err := g.ServeHealth(cfg.Health, &Health{}); err != nil {
		return err
	}
	log.Info("stit-signer is ready", "identity", id.String(), "key", s.Key.ID, "controlKeys", len(s.Control), "approvers", len(s.Approvers), "minApprovals", s.MinApprovals, "version", Version)
	return g.Wait()
}
