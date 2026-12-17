// Command stit-signer is the independent second signer of policy bundles.
// It runs apart from the control plane, with its own key and its own memory
// of what it signed, and admits only the control plane's certificate.
//
//	stit-signer --config /etc/stit/signer.yaml
//
// The configuration file is documented in deploy/config/signer.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{
		Name: "stit-signer", Summary: "STIT independent bundle cosigner",
		Dev: "INSECURE: accept minApprovals: 0 and a state kept in memory",
	}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Signer
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if c.Check {
		if err := cfg.Validate(c.Dev); err != nil {
			return err
		}
		_, err := run.NewSigner(&cfg)
		return err
	}
	return run.Signer(c.Ctx, &cfg, run.SignerOptions{Dev: c.Dev}, c.Log)
}
