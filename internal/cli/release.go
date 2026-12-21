package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/update"
)

const releasePurpose = "release"

func releaseKey(e *Env, args []string) error {
	fs := e.flagSet("release key", "release key --dir DIR")
	dir := fs.String("dir", "", "directory for release.key; keep it off the build system")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	if *dir == "" {
		return usagef("--dir is required")
	}
	k, err := keys.LoadOrGenerate(*dir, releasePurpose)
	if err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(map[string]string{k.ID: jose.B64(k.Public())}, "", "  ")
	e.outf("%s\n", raw)
	return nil
}

func releaseManifest(e *Env, args []string) error {
	fs := e.flagSet("release manifest", "release manifest --version V --floor V --sequence N [--platform linux-amd64] [--days 90] -o manifest.json FILE...")
	version := fs.String("version", "", "version of the release")
	floor := fs.String("floor", "", "lowest version that may still run")
	seq := fs.Int64("sequence", 0, "number of this manifest, higher than every one before it")
	platform := fs.String("platform", "linux-amd64", "operating system and architecture")
	days := fs.Int("days", 90, "days until the manifest expires")
	out := fs.String("o", "", "file to write; an existing one is not replaced")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, -1); err != nil {
		return err
	}
	if *out == "" || *days < 1 || *days > 400 {
		return usagef("-o and --days between 1 and 400 are required")
	}
	m, err := update.Describe(update.Manifest{Platform: *platform, Version: *version, Floor: *floor, Sequence: *seq, NotAfter: e.Now().Add(time.Duration(*days) * 24 * time.Hour).Unix()}, pos)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(dsse.New(update.PayloadType, raw).Marshal())
	return errors.Join(err, f.Close())
}

// releaseSign shows what is being signed: the signer decides about that, not
// about a file name.
func releaseSign(e *Env, args []string) error {
	fs := e.flagSet("release sign", "release sign --dir DIR manifest.json")
	dir := fs.String("dir", "", "directory with release.key")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	if *dir == "" {
		return usagef("--dir is required")
	}
	k, err := keys.Load(*dir, releasePurpose)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(pos[0])
	if err != nil {
		return err
	}
	env, err := dsse.Parse(raw)
	if err != nil {
		return err
	}
	if env.PayloadType != update.PayloadType {
		return dsse.ErrType
	}
	payload, err := jose.UnB64(env.Payload)
	if err != nil {
		return err
	}
	var m update.Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return err
	}
	if err := m.Check(); err != nil {
		return err
	}
	if err := env.Sign(k.ID, k.Signer()); err != nil {
		return err
	}
	if err := os.WriteFile(pos[0], env.Marshal(), 0o644); err != nil {
		return err
	}
	pretty, _ := json.MarshalIndent(m, "", "  ")
	e.outf("%s\nsigned by %s (%d signatures)\n", pretty, k.ID, len(env.Signatures))
	return nil
}

func updateHost(e *Env, args []string) error {
	fs := e.flagSet("update", "update [--config /etc/stit/update.json] [--check]")
	path := fs.String("config", "/etc/stit/update.json", "configuration of the updater")
	check := fs.Bool("check", false, "only say whether there is an update")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	st, err := os.Stat(*path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by others", *path)
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	cfg, err := update.ParseConfig(raw)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(filepath.Join(cfg.StateDir, "update.lock"))
	if err != nil {
		return fmt.Errorf("another update is running: %w", err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	u := &update.Updater{Config: cfg, Client: &http.Client{Timeout: 10 * time.Minute}, Clock: e.Now, Log: slog.New(slog.NewJSONHandler(e.Stderr, nil)),
		Restart: func(ctx context.Context, unit string) error {
			out, err := exec.CommandContext(ctx, "systemctl", "restart", "--", unit).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		},
		Active: func(ctx context.Context, unit string) bool {
			return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "--", unit).Run() == nil
		},
	}
	r, err := u.Run(ctx, *check)
	switch {
	case err != nil:
		return err
	case *check && r.Changed:
		e.outf("%s is available\n", r.Version)
	case r.Changed:
		e.outf("updated to %s\n", r.Version)
	default:
		e.outf("%s is installed; nothing to do\n", r.Version)
	}
	return nil
}
