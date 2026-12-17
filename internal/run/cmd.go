package run

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/brstic/stit/internal/config"
)

// Cmd is the parsed command line of a service binary.
type Cmd struct {
	Name string
	// Ctx ends on SIGINT or SIGTERM.
	Ctx context.Context
	Log *slog.Logger
	// ConfigPath is --config (or STIT_CONFIG).
	ConfigPath string
	// Dev is --dev, for the binaries that have it.
	Dev bool
	// Check is --check: validate the configuration and exit.
	Check bool
	// Args are the positional arguments (a subcommand, if any).
	Args []string
	Env  config.Getenv
}

// Config is implemented by every configuration type.
type Config interface {
	ApplyEnv(config.Getenv)
}

// Load reads the configuration file and applies the environment overrides.
func (c *Cmd) Load(v Config) error {
	if c.ConfigPath == "" {
		return errors.New("--config (or STIT_CONFIG) is required")
	}
	if err := config.Load(c.ConfigPath, v); err != nil {
		return err
	}
	v.ApplyEnv(c.Env)
	return nil
}

// Probe asks the health listener of a process on this machine. It lets a
// container health check run without a shell or an HTTP client in the
// image. Only plain HTTP to loopback is accepted: this is not a general
// purpose client.
func Probe(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%q is not an http:// URL", raw)
	}
	if host := u.Hostname(); host != "localhost" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return errors.New("only a health listener on this machine (loopback) can be probed")
		}
	}
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(u.String())
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// MainOptions describe a service binary.
type MainOptions struct {
	// Name is the binary name; Summary one line about it.
	Name, Summary string
	// Dev adds the --dev flag with this description.
	Dev string
	// Subcommands are listed in --help.
	Subcommands []string
}

// Main is the main function of every service binary: flags, logger, signal
// handling and one exit path. It returns the process exit code.
func Main(o MainOptions, args []string, stderr io.Writer, start func(*Cmd) error) int {
	fs := flag.NewFlagSet(o.Name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	c := &Cmd{Name: o.Name, Env: os.Getenv}
	fs.StringVar(&c.ConfigPath, "config", os.Getenv("STIT_CONFIG"), "path of the YAML configuration file (env STIT_CONFIG)")
	level := fs.String("log-level", os.Getenv("STIT_LOG_LEVEL"), "debug, info, warn or error (env STIT_LOG_LEVEL; default info)")
	version := fs.Bool("version", false, "print the version and exit")
	fs.BoolVar(&c.Check, "check", false, "validate the configuration and exit")
	probe := fs.String("probe", "", "GET this health URL of a process on this machine (http://127.0.0.1:PORT/healthz) and exit 0 if it answers 200; for container health checks")
	if o.Dev != "" {
		fs.BoolVar(&c.Dev, "dev", false, o.Dev)
	}
	fs.Usage = func() {
		fmt.Fprintf(stderr, "%s - %s\n\nUsage: %s [flags]", o.Name, o.Summary, o.Name)
		for _, s := range o.Subcommands {
			fmt.Fprintf(stderr, "\n       %s [flags] %s", o.Name, s)
		}
		fmt.Fprint(stderr, "\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *version {
		fmt.Fprintf(stderr, "%s %s\n", o.Name, Version)
		return 0
	}
	if *probe != "" {
		if err := Probe(*probe); err != nil {
			fmt.Fprintf(stderr, "%s: probe: %v\n", o.Name, err)
			return 1
		}
		return 0
	}
	c.Args = fs.Args()
	log, err := Logger(stderr, *level, o.Name)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", o.Name, err)
		return 2
	}
	c.Log = log
	ctx, stop := SignalContext()
	defer stop()
	c.Ctx = ctx
	if err := start(c); err != nil {
		log.Error(o.Name+" stopped", "error", err.Error())
		return 1
	}
	if c.Check {
		log.Info("the configuration is valid", "config", c.ConfigPath)
		return 0
	}
	log.Info(o.Name + " stopped")
	return 0
}
