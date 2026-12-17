// Command stit-egress is the proxy through which workloads open connections
// of their own. The starting state is refusal: a workload reaches what its
// EgressPolicy names and nothing else. The proxy resolves names itself,
// checks every address of the answer, refuses blind tunnels to destinations
// whose methods or paths are restricted, and does not follow redirects.
//
//	stit-egress --config /etc/stit/egress.yaml
//
// The configuration file is documented in deploy/config/egress.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-egress", Summary: "STIT egress proxy for workloads"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Egress
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if c.Check {
		return cfg.Validate()
	}
	return run.Egress(c.Ctx, &cfg, c.Log)
}
