// Command stit-license-signer is the isolated holder of the licence key. It
// builds every entitlement itself from a payment confirmation signed by the
// payment ledger and answers only the licence brokers it is told about.
//
//	stit-license-signer --config /etc/stit/license-signer.yaml
//	stit-license-signer --config /etc/stit/license-signer.yaml migrate
//
// The configuration file is documented in deploy/config/license-signer.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{
		Name: "stit-license-signer", Summary: "STIT isolated licence signer",
		Subcommands: []string{"migrate   apply the migrations of the journal database and exit"},
	}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.LicenseSigner
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if c.Check {
		return cfg.Validate()
	}
	switch {
	case len(c.Args) == 0:
		return run.LicenseSigner(c.Ctx, &cfg, c.Log)
	case len(c.Args) == 1 && c.Args[0] == "migrate":
		return run.MigrateStore(c.Ctx, cfg.Journal, c.Log)
	}
	return fmt.Errorf("unknown arguments %q (the only subcommand is migrate)", c.Args)
}
