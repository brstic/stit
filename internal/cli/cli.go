// Package cli implements the `stit` command: the operator's tools (the
// deployment CA, the key set, configuration of the Rust instances) and the
// user's commands against the control plane (sign-in, device registration,
// policy review and release, private access through a relay, revocation and
// the audit trail).
//
// It uses only the standard flag package. Every command is a function of its
// arguments and an Env, so the tests drive it without a process.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/private"
)

// Env is the outside world of a command.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	Now    func() time.Time
}

func (e *Env) outf(format string, a ...any) { fmt.Fprintf(e.Stdout, format, a...) }
func (e *Env) errf(format string, a ...any) { fmt.Fprintf(e.Stderr, format, a...) }

// usageError is a mistake in the command line: exit code 2.
type usageError struct{ msg string }

func (u *usageError) Error() string { return u.msg }

func usagef(format string, a ...any) error { return &usageError{fmt.Sprintf(format, a...)} }

// exitError ends the command with a specific exit code after printing msg
// (when not empty).
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

type command struct {
	name    string
	summary string
	run     func(e *Env, args []string) error
	sub     []command
}

func commands() []command {
	return []command{
		{name: "ca", summary: "deployment certificate authority", sub: []command{
			{name: "init", summary: "create the CA of a trust domain", run: caInit},
			{name: "issue", summary: "issue a certificate with a SPIFFE identity", run: caIssue},
		}},
		{name: "keys", summary: "signing keys of the platform", sub: []command{
			{name: "generate", summary: "create the control key set, the signer key and the trust file", run: keysGenerate},
			{name: "new", summary: "create one new key, to replace another", run: keysNew},
			{name: "public", summary: "print the public half of a key kept in Vault, an HSM or a file", run: keysPublic},
			{name: "trust", summary: "write the trust file from public halves", run: keysTrust},
		}},
		{name: "release", summary: "signed releases for the update channel", sub: []command{
			{name: "key", summary: "create a release key and print its public half", run: releaseKey},
			{name: "manifest", summary: "describe the files of a release", run: releaseManifest},
			{name: "sign", summary: "add one signature to a manifest", run: releaseSign},
		}},
		{name: "update", summary: "bring the programs on this host up to date", run: updateHost},
		{name: "config", summary: "configuration of the Rust instances", sub: []command{
			{name: "connector", summary: "write the JSON configuration of stit-connector or stit-agent", run: configConnector},
		}},
		{name: "login", summary: "sign in and remember the control plane", run: login},
		{name: "whoami", summary: "show the signed-in identity", run: whoami},
		{name: "device", summary: "the device key of this computer", sub: []command{
			{name: "init", summary: "create the device key if there is none", run: deviceInit},
			{name: "pubkey", summary: "print the public device key", run: devicePubkey},
			{name: "register", summary: "bind the device key to the signed-in user", run: deviceRegister},
			{name: "list", summary: "list the registered devices of the user", run: deviceList},
			{name: "remove", summary: "remove a registered device", run: deviceRemove},
		}},
		{name: "policy", summary: "policy revisions and releases", sub: []command{
			{name: "validate", summary: "check policy files", run: policyValidate},
			{name: "propose", summary: "store policy files as a new revision", run: policyPropose},
			{name: "unit", summary: "write the systemd unit that contains a workload", run: policyUnit},
			{name: "container", summary: "write the rootless container that contains a workload", run: policyContainer},
			{name: "kubernetes", summary: "write what holds the workloads of a namespace: accounts, network and admission", run: policyKubernetes},
			{name: "firewall", summary: "write the rules of a site's router: private services only through the connectors", run: policyFirewall},
			{name: "list", summary: "list revisions", run: policyList},
			{name: "show", summary: "show one revision", run: policyShow},
			{name: "release", summary: "start the staged rollout of an approved revision", run: policyRelease},
			{name: "halt", summary: "stop a rollout and give its instances the previous policy back", run: policyHalt},
		}},
		{name: "approve", summary: "approve as an independent person", sub: []command{
			{name: "policy", summary: "approve a policy revision, signed with the device key", run: approvePolicy},
			{name: "operation", summary: "approve one business operation above its limit", run: approveOperation},
		}},
		{name: "connect", summary: "open a session and forward a local port to a private service", run: connect},
		{name: "sessions", summary: "access sessions", sub: []command{
			{name: "list", summary: "list sessions", run: sessionsList},
			{name: "revoke", summary: "end a session", run: revokeSession},
		}},
		{name: "revoke", summary: "revocation", sub: []command{
			{name: "session", summary: "end a session", run: revokeSession},
			{name: "subject", summary: "cut off everything issued to a person", run: revokeSubject},
			{name: "key", summary: "void every grant a signing key issued", run: revokeKey},
			{name: "workload", summary: "void the certificates of an application", run: revokeWorkload},
			{name: "everything", summary: "void every session, grant and task issued so far", run: revokeEverything},
		}},
		{name: "instances", summary: "enforcement points", sub: []command{
			{name: "list", summary: "list the instances the control plane has heard from", run: instancesList},
			{name: "dependencies", summary: "list where the workloads were seen connecting to, and what the policy says of it", run: instancesDependencies},
			{name: "offline-package", summary: "write a signed offline package for an instance without a control link", run: instancesOfflinePackage},
		}},
		{name: "inventory", summary: "what stands open around the hosts", sub: []command{
			{name: "network", summary: "report security groups, load balancers, VPN and published ports", run: inventoryNetwork},
		}},
		{name: "availability", summary: "whether people get through to a service", sub: []command{
			{name: "watch", summary: "open a flow at intervals and record what happens", run: availabilityWatch},
			{name: "report", summary: "hold the record against a target", run: availabilityReport},
		}},
		{name: "audit", summary: "the audit trail", sub: []command{
			{name: "verify", summary: "verify the chain and its checkpoints", run: auditVerify},
			{name: "checkpoint", summary: "anchor the head of the chain now", run: auditCheckpoint},
		}},
	}
}

func usage(w io.Writer, prefix string, cmds []command) {
	fmt.Fprintf(w, "Usage: %s <command> [flags]\n\nCommands:\n", prefix)
	for _, c := range cmds {
		if len(c.sub) == 0 {
			fmt.Fprintf(w, "  %-26s %s\n", c.name, c.summary)
			continue
		}
		for _, s := range c.sub {
			fmt.Fprintf(w, "  %-26s %s\n", c.name+" "+s.name, s.summary)
		}
	}
	fmt.Fprintf(w, "\nRun `%s <command> --help` for the flags of a command.\n", prefix)
}

func find(cmds []command, name string) *command {
	for i := range cmds {
		if cmds[i].name == name {
			return &cmds[i]
		}
	}
	return nil
}

// Main runs the command line and returns the exit code: 0 success, 1
// failure, 2 wrong usage, 3 a forwarder whose session ended.
func Main(args []string, e *Env) int {
	if e.Getenv == nil {
		e.Getenv = os.Getenv
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	cmds := commands()
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage(e.Stderr, "stit", cmds)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	if args[0] == "version" || args[0] == "--version" {
		e.outf("stit %s\n", Version)
		return 0
	}
	c := find(cmds, args[0])
	if c == nil {
		e.errf("stit: unknown command %q\n\n", args[0])
		usage(e.Stderr, "stit", cmds)
		return 2
	}
	name, rest := "stit "+c.name, args[1:]
	if len(c.sub) > 0 {
		if len(rest) == 0 || rest[0] == "-h" || rest[0] == "--help" {
			usage(e.Stderr, name, c.sub)
			if len(rest) == 0 {
				return 2
			}
			return 0
		}
		s := find(c.sub, rest[0])
		if s == nil {
			e.errf("%s: unknown subcommand %q\n\n", name, rest[0])
			usage(e.Stderr, name, c.sub)
			return 2
		}
		c, name, rest = s, name+" "+s.name, rest[1:]
	}
	err := c.run(e, rest)
	var ue *usageError
	var xe *exitError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ue):
		e.errf("%s: %s\n", name, ue.msg)
		return 2
	case errors.As(err, &xe):
		if xe.msg != "" {
			e.errf("%s: %s\n", name, xe.msg)
		}
		return xe.code
	}
	e.errf("%s: %v\n", name, err)
	return 1
}

// Version is printed by `stit version`. Release builds set it with -ldflags.
var Version = "0.1.0"

// ---- flag helpers ----------------------------------------------------------

// flagSet returns a FlagSet that reports errors instead of exiting and
// prints its help on the command's stderr.
func (e *Env) flagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(e.Stderr, "Usage: stit %s\n", synopsis)
		n := 0
		fs.VisitAll(func(*flag.Flag) { n++ })
		if n > 0 {
			fmt.Fprint(e.Stderr, "\nFlags:\n")
			fs.PrintDefaults()
		}
	}
	return fs
}

// parse parses flags that may stand before, between and after positional
// arguments (`stit connect orders-db -L 5432`), which the flag package does
// not do by itself. "--" ends the flags.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, &usageError{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		// Parse stops at the first positional argument or after "--".
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// want checks the number of positional arguments.
func want(fs *flag.FlagSet, positional []string, min, max int) error {
	if len(positional) < min || max >= 0 && len(positional) > max {
		fs.Usage()
		return usagef("wrong number of arguments")
	}
	return nil
}

// list is a repeatable or comma separated string flag.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }
func (l *list) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// ---- files -----------------------------------------------------------------

// writeNew creates a file that must not exist yet.
func writeNew(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if mode == 0o600 {
		err := private.Write(path, data, os.O_EXCL)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists already; it is not overwritten", path)
		}
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists already; it is not overwritten", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeSecret replaces a file that only its owner may read.
func writeSecret(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := private.Write(tmp, data, os.O_TRUNC); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readSources reads policy files. A directory contributes its *.yaml and
// *.yml files in name order; "-" is standard input. Several documents are
// joined into one multi-document source.
func readSources(e *Env, paths []string) (string, error) {
	var parts []string
	for _, p := range paths {
		if p == "-" {
			raw, err := io.ReadAll(e.Stdin)
			if err != nil {
				return "", err
			}
			parts = append(parts, string(raw))
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		files := []string{p}
		if st.IsDir() {
			files = nil
			for _, pat := range []string{"*.yaml", "*.yml"} {
				m, _ := filepath.Glob(filepath.Join(p, pat))
				files = append(files, m...)
			}
			sort.Strings(files)
			if len(files) == 0 {
				return "", fmt.Errorf("%s contains no .yaml files", p)
			}
		}
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			parts = append(parts, string(raw))
		}
	}
	if len(parts) == 0 {
		return "", usagef("name at least one policy file or directory")
	}
	return strings.Join(parts, "\n---\n"), nil
}
