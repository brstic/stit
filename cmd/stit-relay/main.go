// Command stit-relay is one relay of one zone: connectors dial in on the
// tunnel listener, users connect on the client listener. It holds no policy
// and no destination addresses.
//
//	stit-relay --config /etc/stit/relay.yaml
//
// The configuration file is documented in deploy/config/relay.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-relay", Summary: "STIT relay of one zone"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Relay
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if c.Check {
		return cfg.Validate()
	}
	return run.Relay(c.Ctx, &cfg, c.Log)
}
