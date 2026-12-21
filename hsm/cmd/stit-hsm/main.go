// Command stit-hsm serves signatures by keys in a PKCS#11 device to the
// STIT services of this host (deploy/config/hsm.yaml).
//
//	stit-hsm --config /etc/stit/hsm.yaml                 serve
//	stit-hsm --config /etc/stit/hsm.yaml generate NAME   create a configured key in the device
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/brstic/stit/hsm"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/run"
)

// Config is the configuration of stit-hsm. The PIN comes from STIT_HSM_PIN
// or pinFile, never from this file.
type Config struct {
	Module  string                   `yaml:"module"`
	Token   string                   `yaml:"token"`
	PINFile string                   `yaml:"pinFile"`
	Socket  string                   `yaml:"socket"`
	Keys    map[string]hsm.KeyConfig `yaml:"keys"`
	Health  config.Health            `yaml:"health"`

	pin string
}

// ApplyEnv reads the PIN.
func (c *Config) ApplyEnv(env config.Getenv) { c.pin = env("STIT_HSM_PIN") }

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Module == "" || c.Token == "" || c.Socket == "" || len(c.Keys) == 0 {
		return errors.New("module, token, socket and keys are required")
	}
	labels := map[string]string{}
	for name, k := range c.Keys {
		if k.Label == "" || len(k.Users) == 0 {
			return fmt.Errorf("keys.%s needs a label and at least one user id", name)
		}
		if other := labels[k.Label]; other != "" {
			return fmt.Errorf("keys.%s and keys.%s are the same key", name, other)
		}
		labels[k.Label] = name
	}
	return nil
}

func main() {
	os.Exit(run.Main(run.MainOptions{Name: "stit-hsm", Summary: "signatures by keys in a PKCS#11 device", Subcommands: []string{"generate NAME   create a configured key in the device and print its public half"}}, os.Args[1:], os.Stderr, start))
}

func start(c *run.Cmd) error {
	var cfg Config
	if err := c.Load(&cfg); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil || c.Check {
		return err
	}
	if cfg.pin == "" && cfg.PINFile != "" {
		fi, err := os.Stat(cfg.PINFile)
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s is readable by others", cfg.PINFile)
		}
		raw, err := os.ReadFile(cfg.PINFile)
		if err != nil {
			return err
		}
		cfg.pin = strings.TrimSpace(string(raw))
	}
	if cfg.pin == "" {
		return errors.New("the PIN is missing: STIT_HSM_PIN or pinFile")
	}
	d, err := hsm.Open(cfg.Module, cfg.Token, cfg.pin)
	if err != nil {
		return err
	}
	defer d.Close()
	switch {
	case len(c.Args) == 2 && c.Args[0] == "generate":
		k, ok := cfg.Keys[c.Args[1]]
		if !ok {
			return fmt.Errorf("%q is not under keys in the configuration", c.Args[1])
		}
		pub, err := d.Generate(k.Label)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"name": c.Args[1], "publicKey": jose.B64(pub)})
	case len(c.Args) > 0:
		return fmt.Errorf("unexpected arguments %q", c.Args)
	}
	// Every key must be usable before the first service asks.
	for name, k := range cfg.Keys {
		if _, err := d.Public(k.Label); err != nil {
			return fmt.Errorf("keys.%s: %w", name, err)
		}
	}
	ln, err := hsm.Listen(cfg.Socket)
	if err != nil {
		return err
	}
	s := &hsm.Server{Device: d, Keys: cfg.Keys, Log: c.Log}
	g := run.NewGroup(c.Ctx, c.Log)
	g.Serve("hsm", s.HTTPServer(), ln)
	ready := func(context.Context) (bool, map[string]any) {
		for _, k := range cfg.Keys {
			if _, err := d.Public(k.Label); err != nil {
				return false, map[string]any{"device": "error"}
			}
		}
		return true, map[string]any{"keys": len(cfg.Keys)}
	}
	if err := g.ServeHealth(cfg.Health, &run.Health{Ready: ready, Stats: s.Stats}); err != nil {
		return err
	}
	c.Log.Info("stit-hsm is ready", "token", cfg.Token, "keys", len(cfg.Keys), "socket", cfg.Socket)
	return g.Wait()
}
