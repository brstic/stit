package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/brstic/stit/internal/keys"
)

// keysPublic lets every holder of a key hand over its public half without
// anyone else touching the private one: the control plane's operator, the
// cosigner's and the licence signer's each run it where their key is.
func keysPublic(e *Env, args []string) error {
	fs := e.flagSet("keys public", "keys public (--dir DIR | --hsm-socket PATH --name NAME | --vault URL --name NAME) PURPOSE")
	dir := fs.String("dir", "", "key directory")
	socket := fs.String("hsm-socket", "", "socket of stit-hsm")
	vault := fs.String("vault", "", "address of Vault (token from STIT_VAULT_TOKEN)")
	mount := fs.String("vault-mount", "transit", "transit mount")
	name := fs.String("name", "", "name of the key in the HSM or Vault")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var k *keys.Key
	switch {
	case *dir != "" && *socket == "" && *vault == "":
		k, err = keys.Load(*dir, pos[0])
	case *socket != "" && *dir == "" && *vault == "" && *name != "":
		k, err = keys.FromHSM(ctx, &keys.HSMKey{Socket: *socket, Name: *name}, pos[0])
	case *vault != "" && *dir == "" && *socket == "" && *name != "":
		k, err = keys.FromVault(ctx, &keys.VaultTransit{Address: *vault, Mount: *mount, Name: *name, Token: os.Getenv("STIT_VAULT_TOKEN")}, pos[0])
	default:
		return usagef("name exactly one place: --dir, or --hsm-socket or --vault with --name")
	}
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(keys.PublicOf(k), "", "  ")
	if err != nil {
		return err
	}
	e.outf("%s\n", raw)
	return nil
}

// keysNew creates one key in a directory of its own, so that a key is
// replaced without touching the others.
func keysNew(e *Env, args []string) error {
	fs := e.flagSet("keys new", "keys new --dir DIR PURPOSE")
	dir := fs.String("dir", "", "directory for PURPOSE.key; a key that is there is not replaced")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	switch pos[0] {
	case keys.Grant, keys.Lease, keys.Revocation, keys.Bundle, keys.Audit, keys.Cosign, keys.Entitle:
	default:
		return usagef("%q is not the purpose of a platform key", pos[0])
	}
	if *dir == "" {
		return usagef("--dir is required")
	}
	if _, err := os.Lstat(filepath.Join(*dir, pos[0]+".key")); err == nil {
		return fmt.Errorf("%s has a %s key already", *dir, pos[0])
	}
	k, err := keys.Generate(pos[0])
	if err != nil {
		return err
	}
	if err := k.Save(*dir); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(keys.PublicOf(k), "", "  ")
	e.outf("%s\n", raw)
	return nil
}

// keysTrust writes the trust file every enforcement point pins.
func keysTrust(e *Env, args []string) error {
	fs := e.flagSet("keys trust", "keys trust --trust-domain DOMAIN [--issuer stit-control] [--ca ca.crt] -o trust.json PUBLIC.json...")
	td := fs.String("trust-domain", "", "trust domain of the deployment")
	issuer := fs.String("issuer", "stit-control", "grant issuer id (must equal `issuer` in the control plane's configuration)")
	caFile := fs.String("ca", "", "CA certificate to embed")
	out := fs.String("o", "", "file to write; an existing one is not replaced")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 32); err != nil {
		return err
	}
	if *td == "" || *out == "" {
		return usagef("--trust-domain and -o are required")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists already", *out)
	}
	var files []keys.PublicFile
	for _, p := range pos {
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var f keys.PublicFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		files = append(files, f)
	}
	t, err := keys.TrustFrom(*td, *issuer, files)
	if err != nil {
		return err
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		if got, err := trustDomainOf(pem); err != nil || got != *td {
			return usagef("the CA is not of trust domain %s", *td)
		}
		t.CA = string(pem)
	}
	if err := t.Save(*out); err != nil {
		return err
	}
	e.outf("trust file %s\n", *out)
	return nil
}
