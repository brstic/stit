package run

import (
	"context"
	"fmt"
	"time"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/keys"
)

// loadKey returns the key of purpose: from Vault when the configuration
// names it there, else from the key directory.
func loadKey(v *config.Vault, dir, purpose string) (*keys.Key, error) {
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
