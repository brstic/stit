package run

import (
	"context"
	"fmt"
	"time"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/keys"
)

// loadKey returns the key of purpose: from the HSM or Vault when the
// configuration names it there, else from the key directory.
func loadKey(v *config.Vault, h *config.HSM, dir, purpose string) (*keys.Key, error) {
	if h != nil {
		if name, ok := h.Keys[purpose]; ok {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			k, err := keys.FromHSM(ctx, &keys.HSMKey{Socket: h.Socket, Name: name}, purpose)
			if err != nil {
				return nil, fmt.Errorf("key %q in the HSM: %w", purpose, err)
			}
			return k, nil
		}
	}
	if v != nil {
		if name, ok := v.Keys[purpose]; ok {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			k, err := keys.FromVault(ctx, &keys.VaultTransit{Address: v.Address, Mount: v.Mount, Name: name, Token: v.Token}, purpose)
			if err != nil {
				return nil, fmt.Errorf("key %q in vault: %w", purpose, err)
			}
			return k, nil
		}
	}
	return keys.Load(dir, purpose)
}
