// Command stit-gateway is the public HTTP gateway: the only component of a
// workload that faces the internet. It enforces the route policy of the
// last bundle it verified and keeps working on it when the control plane is
// away, until the bundle expires.
//
//	stit-gateway --config /etc/stit/gateway.yaml
//
// The configuration file is documented in deploy/config/gateway.yaml.
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-gateway", Summary: "STIT public HTTP gateway"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Gateway
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if c.Check {
		return cfg.Validate()
	}
	return run.Gateway(c.Ctx, &cfg, c.Env, c.Log)
}
