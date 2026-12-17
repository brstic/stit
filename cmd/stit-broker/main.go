// Command stit-broker is the operation broker of the Workshop example. One
// process serves one domain: the operations on orders, licence issuing, or
// the payment ledger of the licensing domain.
//
//	stit-broker --config /etc/stit/broker-orders.yaml
//	stit-broker --config /etc/stit/broker-orders.yaml migrate
//	stit-broker --config /etc/stit/broker-orders.yaml seed
//
// The configuration file is documented in deploy/config/broker-*.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{
		Name: "stit-broker", Summary: "STIT operation broker (orders, licensing or payment ledger)",
		Subcommands: []string{
			"migrate   apply the database migrations and exit",
			"seed      write the example records of the domain into its database and exit (evaluation)",
		},
	}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Broker
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if c.Check {
		return cfg.Validate()
	}
	switch {
	case len(c.Args) == 0:
		return run.Broker(c.Ctx, &cfg, c.Log)
	case len(c.Args) == 1 && c.Args[0] == "migrate":
		return run.MigrateStore(c.Ctx, cfg.Store, c.Log)
	case len(c.Args) == 1 && c.Args[0] == "seed":
		return run.SeedBroker(c.Ctx, &cfg, c.Log)
	}
	return fmt.Errorf("unknown arguments %q (the subcommands are migrate and seed)", c.Args)
}
