// Command stit-gateway-http3 is stit-gateway with HTTP/3 beside HTTP/1.1 and
// HTTP/2. It reads the same configuration, with the section http3.
//
//	stit-gateway-http3 --config /etc/stit/gateway.yaml
package main

import (
	"fmt"
	"os"

	"github.com/brstic/stit/http3"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-gateway-http3", Summary: "STIT public HTTP gateway with HTTP/3"}, os.Args[1:], os.Stderr, start))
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
	return run.GatewayHTTP3(c.Ctx, &cfg, c.Env, c.Log, http3.Listen)
}
