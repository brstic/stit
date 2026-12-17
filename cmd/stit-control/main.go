// Command stit-control is the control plane: the registry of policy
// revisions, approvals and releases, the staged rollout of signed bundles,
// sessions, revocation and the audit trail.
//
//	stit-control --config /etc/stit/control.yaml
//	stit-control --config /etc/stit/control.yaml migrate
//	stit-control --config dev.yaml --dev
//
// The configuration file is documented in deploy/config/control.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{
		Name: "stit-control", Summary: "STIT control plane",
		Dev:         "INSECURE: replace the identity provider with the built-in development one (loopback only)",
		Subcommands: []string{"migrate   apply the database migrations and exit"},
	}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Control
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if c.Check {
		return cfg.Validate(c.Dev)
	}
	switch {
	case len(c.Args) == 0:
		return run.Control(c.Ctx, &cfg, run.ControlOptions{Dev: c.Dev}, c.Log)
	case len(c.Args) == 1 && c.Args[0] == "migrate":
		return run.MigrateControl(c.Ctx, &cfg, c.Log)
	}
	return fmt.Errorf("unknown arguments %q (the only subcommand is migrate)", c.Args)
}
