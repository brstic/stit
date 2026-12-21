// Command stit-extauthz serves the gateway's decisions as Envoy's gRPC
// external authorization service. It reads the same configuration as
// stit-gateway (deploy/config/gateway.yaml); `listen` is the gRPC listener
// and `extAuthz` is implied.
//
//	stit-extauthz --config /etc/stit/gateway.yaml
package main

import (
	"context"
	"fmt"
	"net"
	"os"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/brstic/stit/extauthz"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-extauthz", Summary: "STIT gateway decisions as Envoy's gRPC ext_authz service"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.Gateway
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	cfg.ExtAuthz = true
	if c.Check {
		return cfg.Validate()
	}
	gi, err := run.BuildGateway(c.Ctx, &cfg, c.Env, c.Log)
	if err != nil {
		return err
	}
	var opts []grpc.ServerOption
	if cfg.TLS.Set() {
		creds, err := credentials.NewServerTLSFromFile(cfg.TLS.Cert, cfg.TLS.Key)
		if err != nil {
			return err
		}
		opts = append(opts, grpc.Creds(creds))
	} else if !config.IsLoopback(cfg.Listen) {
		return fmt.Errorf("listen: without tls the ext_authz service must listen on loopback (next to Envoy)")
	}
	srv := grpc.NewServer(opts...)
	authv3.RegisterAuthorizationServer(srv, &extauthz.Server{Gateway: gi.Gateway})
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	g := run.NewGroup(c.Ctx, c.Log)
	if cfg.XDS != nil {
		x := &extauthz.XDS{Source: gi.Gateway.Source, Config: *cfg.XDS, Backends: cfg.Backends, TrustDomain: cfg.TrustDomain, Log: c.Log}
		x.Register(c.Ctx, srv)
		g.Go("xds", x.Run)
	}
	gi.Sync(g)
	g.Go("grpc", func(ctx_ context.Context) error {
		go func() { <-ctx_.Done(); srv.GracefulStop() }()
		return srv.Serve(ln)
	})
	if err := g.ServeHealth(cfg.Health, &run.Health{Ready: gi.Ready, Stats: gi.Gateway.Stats}); err != nil {
		return err
	}
	c.Log.Info("stit-extauthz is ready", "identity", gi.ID.String(), "listen", ln.Addr().String())
	return g.Wait()
}
