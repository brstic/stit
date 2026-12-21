// Command stit-sqlproxy enforces the policy's SQL rules in front of
// PostgreSQL databases (deploy/config/sqlproxy.yaml).
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/run"
	"github.com/brstic/stit/sqlproxy"
)

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-sqlproxy", Summary: "STIT SQL proxy: statement groups and result volume for PostgreSQL"}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg config.SQLProxy
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if len(c.Args) > 0 {
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	if err := cfg.Validate(); err != nil || c.Check {
		return err
	}
	pt, err := run.BuildPoint(&cfg.Point, c.Log)
	if err != nil {
		return err
	}
	// Loading the parser takes seconds; no client should wait for it.
	if _, r := sqlproxy.Check("SELECT 1", sqlproxy.NewAllowed([]string{sqlproxy.Read})); r != nil {
		return fmt.Errorf("the SQL parser does not work: %w", r)
	}
	p := &sqlproxy.Proxy{Source: pt.Source, Events: pt.Events, Log: c.Log}
	type listener struct {
		ln net.Listener
		db sqlproxy.Database
	}
	var ls []listener
	for name, d := range cfg.Databases {
		db := sqlproxy.Database{Service: name, Upstream: d.Upstream}
		host, _, err := net.SplitHostPort(d.Upstream)
		if err != nil {
			return err
		}
		if d.UpstreamCA != "" {
			pool, err := run.LoadPool(d.UpstreamCA)
			if err != nil {
				return err
			}
			if d.UpstreamName != "" {
				host = d.UpstreamName
			}
			db.UpstreamTLS = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, ServerName: host}
		} else if !config.IsLoopback(d.Upstream) {
			c.Log.Warn("the database is reached without TLS outside loopback; set upstreamCA", "service", name)
		}
		if d.TLS.Cert != "" {
			cert, err := tls.LoadX509KeyPair(d.TLS.Cert, d.TLS.Key)
			if err != nil {
				return err
			}
			db.ClientTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		}
		ln, err := net.Listen("tcp", d.Listen)
		if err != nil {
			return err
		}
		ls = append(ls, listener{ln, db})
	}
	g := run.NewGroup(c.Ctx, c.Log)
	pt.Sync(g)
	for _, l := range ls {
		g.Go("sql "+l.db.Service, func(ctx context.Context) error { return p.Serve(ctx, l.ln, l.db) })
	}
	if err := g.ServeHealth(cfg.Health, &run.Health{Ready: pt.Ready, Stats: p.Stats}); err != nil {
		return err
	}
	c.Log.Info("stit-sqlproxy is ready", "identity", pt.ID.String(), "databases", len(ls))
	return g.Wait()
}
