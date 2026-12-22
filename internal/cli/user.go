package cli

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/private"
	"github.com/brstic/stit/internal/sandbox"
	"github.com/brstic/stit/internal/signer"
	"github.com/brstic/stit/internal/store"
)

// simple parses a user command without command specific flags.
func simple(e *Env, name, synopsis string, min, max int, args []string) (*session, []string, error) {
	fs := e.flagSet(name, synopsis)
	var u userFlags
	u.register(e, fs)
	pos, err := parse(fs, args)
	if err != nil {
		return nil, nil, err
	}
	if err := want(fs, pos, min, max); err != nil {
		return nil, nil, err
	}
	s, err := open(e, &u)
	return s, pos, err
}

func (s *session) table() *tabwriter.Writer {
	return tabwriter.NewWriter(s.e.Stdout, 0, 4, 2, ' ', 0)
}

func shortTime(v any) string {
	t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(v))
	if err != nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// ---- stit device -----------------------------------------------------------

func deviceInit(e *Env, args []string) error {
	fs := e.flagSet("device init", "device init")
	var u userFlags
	u.register(e, fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	home, err := homeDir(e, u.home)
	if err != nil {
		return err
	}
	_, statErr := os.Stat(home + "/" + devicePurpose + ".key")
	k, err := keys.LoadOrGenerate(home, devicePurpose)
	if err != nil {
		return err
	}
	if statErr == nil {
		e.outf("the device key exists already: %s\n", jose.Thumbprint(k.Public()))
	} else {
		e.outf("device key created: %s\n", jose.Thumbprint(k.Public()))
	}
	e.outf("  file: %s/%s.key (mode 0600; it never leaves this computer)\n  public key: %s\n", home, devicePurpose, jose.B64(k.Public()))
	e.outf("next: `stit device register`; reviewers also give the public key to the operator of the signer\n")
	return nil
}

func devicePubkey(e *Env, args []string) error {
	fs := e.flagSet("device pubkey", "device pubkey")
	var u userFlags
	u.register(e, fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	home, err := homeDir(e, u.home)
	if err != nil {
		return err
	}
	key, err := loadDeviceKey(home)
	if err != nil {
		return err
	}
	e.outf("%s\n", jose.B64(key.Public().(ed25519.PublicKey)))
	return nil
}

func deviceRegister(e *Env, args []string) error {
	fs := e.flagSet("device register", "device register [--name NAME]")
	var u userFlags
	u.register(e, fs)
	host, _ := os.Hostname()
	name := fs.String("name", host, "a name for this computer")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var d map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/devices", map[string]string{"name": *name}, true, &d)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("device %s registered for %s as %q\n", str(d, "id"), str(d, "subject"), str(d, "name"))
	return nil
}

func deviceList(e *Env, args []string) error {
	s, _, err := simple(e, "device list", "device list", 0, 0, args)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/devices", nil, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "ID\tNAME\tREGISTERED")
	for _, d := range arr(out, "devices") {
		fmt.Fprintf(w, "%s\t%s\t%s\n", str(d, "id"), str(d, "name"), shortTime(d["createdAt"]))
	}
	return w.Flush()
}

func deviceRemove(e *Env, args []string) error {
	s, pos, err := simple(e, "device remove", "device remove ID", 1, 1, args)
	if err != nil {
		return err
	}
	raw, _, err := s.call(http.MethodDelete, "/v1/devices/"+url.PathEscape(pos[0]), nil, false, nil)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("device %s removed\n", pos[0])
	return nil
}

// ---- stit policy -----------------------------------------------------------

func printIssues(e *Env, issues []map[string]any) {
	for _, i := range issues {
		e.outf("  %s %s %s: %s\n", str(i, "severity"), str(i, "code"), str(i, "ref"), str(i, "message"))
	}
}

func printSummary(e *Env, m map[string]any) {
	sum := obj(m, "summary")
	if len(sum) == 0 {
		return
	}
	e.outf("  %d services, %d workloads, %d access, %d operation, %d route, %d egress policies, %d mandatory denies\n",
		num(sum, "services"), num(sum, "workloads"), num(sum, "accessPolicies"), num(sum, "operationPolicies"), num(sum, "routePolicies"), num(sum, "egressPolicies"), num(sum, "mandatoryDenies"))
	if n := num(sum, "tests"); n > 0 {
		e.outf("  %d test cases passed\n", n)
	}
}

func policyValidate(e *Env, args []string) error {
	fs := e.flagSet("policy validate", "policy validate [--offline --tenant T] FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	offline := fs.Bool("offline", false, "compile locally instead of asking the control plane")
	tenant := fs.String("tenant", "", "organisation the documents belong to (with --offline)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	src, err := readSources(e, pos)
	if err != nil {
		return err
	}
	if *offline {
		if *tenant == "" {
			return usagef("--offline needs --tenant")
		}
		res, cerr := compile.Tested(*tenant, u.env, []byte(src))
		if cerr != nil && !errors.Is(cerr, compile.ErrInvalid) {
			return cerr
		}
		for _, i := range res.Issues {
			e.outf("  %s\n", i)
		}
		if cerr != nil {
			return &exitError{code: 1, msg: "the policy has errors"}
		}
		e.outf("valid: %s\n", res.Hash)
		if n := compile.Cases(res.Set); n > 0 {
			e.outf("  %d test cases passed\n", n)
		}
		return nil
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/policies/validate", map[string]string{"source": src}, false, &out)
	if err != nil {
		return err
	}
	valid, _ := out["valid"].(bool)
	if s.json {
		s.printJSON(raw)
	} else {
		printIssues(e, arr(out, "issues"))
		if valid {
			e.outf("valid: %s\n", str(out, "hash"))
			printSummary(e, out)
		}
	}
	if !valid {
		return &exitError{code: 1, msg: "the policy has errors"}
	}
	return nil
}

// compileLocal compiles policy files without asking the control plane.
func compileLocal(e *Env, tenant, env string, files []string) (*compile.Result, error) {
	src, err := readSources(e, files)
	if err != nil {
		return nil, err
	}
	res, err := compile.Source(tenant, env, []byte(src))
	if err != nil {
		if errors.Is(err, compile.ErrInvalid) {
			for _, i := range res.Issues {
				e.errf("  %s\n", i)
			}
			return nil, &exitError{code: 1, msg: "the policy has errors"}
		}
		return nil, err
	}
	return res, nil
}

// policyKubernetes writes the objects that hold the workloads of one
// namespace, for whoever administers the cluster to apply.
func policyKubernetes(e *Env, args []string) error {
	fs := e.flagSet("policy kubernetes", "policy kubernetes --tenant T --namespace NS [--site SITE] [--ingress-from NAMESPACE/NAME] FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	tenant := fs.String("tenant", "", "organisation the documents belong to")
	namespace := fs.String("namespace", "", "namespace of the workloads; nothing else can run in it afterwards")
	site := fs.String("site", "", "only the workloads of this site")
	from := fs.String("ingress-from", "", "namespace and app.kubernetes.io/name of the pods that may connect to the workloads (stit/stit-gateway)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *tenant == "" || len(pos) == 0 {
		return usagef("--tenant, --namespace and policy files are required")
	}
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,56}[a-z0-9])?$`)
	if !label.MatchString(*namespace) {
		return usagef("--namespace must be a Kubernetes name")
	}
	if ns, name, _ := strings.Cut(*from, "/"); *from != "" && (!label.MatchString(ns) || !label.MatchString(name)) {
		return usagef("--ingress-from must be NAMESPACE/NAME, as in stit/stit-gateway")
	}
	res, err := compileLocal(e, *tenant, u.env, pos)
	if err != nil {
		return err
	}
	var list []*policy.Workload
	for _, name := range slices.Sorted(maps.Keys(res.Set.Workloads)) {
		w := res.Set.Workloads[name]
		if *site != "" && w.Spec.Site != *site {
			continue
		}
		if w.Spec.Profile == "ephemeral" {
			e.errf("%s is left out: it runs in a machine of its own per job\n", name)
			continue
		}
		list = append(list, w)
	}
	if len(list) == 0 {
		return errors.New("no workload is left for this namespace")
	}
	admission, err := sandbox.Admission(list, *namespace)
	if err != nil {
		return err
	}
	for _, w := range list {
		e.outf("%s---\n%s---\n", sandbox.ServiceAccount(w, *namespace), sandbox.NetworkPolicy(w, *namespace, compile.EgressTargets(res.Set, w.Metadata.Name), *from))
	}
	e.outf("%s", admission)
	return nil
}

// policyUnit compiles locally: the unit is made where the policy files are,
// and installed by whoever administers the host.
func policyUnit(e *Env, args []string) error {
	fs := e.flagSet("policy unit", "policy unit --tenant T [--exec COMMAND] [--with-apparmor] | --apparmor | --journal | --php-fpm [--socket PATH] WORKLOAD FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	tenant := fs.String("tenant", "", "organisation the documents belong to")
	execStart := fs.String("exec", "", "command the unit runs, with an absolute path; without it a drop-in is written")
	fpm := fs.Bool("php-fpm", false, "write the PHP-FPM configuration of the workload instead of its unit")
	aa := fs.Bool("apparmor", false, "write the AppArmor profile of the workload instead of its unit")
	journal := fs.Bool("journal", false, "write the settings of the workload's journal (limits.logMiB) instead of its unit")
	withAA := fs.Bool("with-apparmor", false, "the unit starts only under the workload's AppArmor profile, which has to be loaded")
	socket := fs.String("socket", "", "with --php-fpm: listen on this Unix socket instead of the policy's port")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *fpm && *execStart != "" || !*fpm && *socket != "" {
		return usagef("--exec belongs to the unit, --socket to --php-fpm")
	}
	if *aa && (*fpm || *withAA || *execStart != "") || *fpm && *withAA || *journal && (*aa || *fpm || *withAA || *execStart != "") {
		return usagef("one file at a time: the unit, --apparmor, --journal or --php-fpm")
	}
	if *tenant == "" || len(pos) < 2 {
		return usagef("--tenant, a workload and policy files are required")
	}
	if *execStart != "" && !strings.HasPrefix(*execStart, "/") || strings.ContainsAny(*execStart, "\r\n") {
		return usagef("--exec must be one line that starts with an absolute path")
	}
	res, err := compileLocal(e, *tenant, u.env, pos[1:])
	if err != nil {
		return err
	}
	w := res.Set.Workloads[pos[0]]
	if w == nil {
		return fmt.Errorf("the policy has no workload %q", pos[0])
	}
	if w.Spec.Profile == "ephemeral" {
		return fmt.Errorf("%s runs in a machine of its own per job; a systemd unit cannot give it that", pos[0])
	}
	if *fpm {
		conf, err := sandbox.PHPFPM(w, *socket)
		if err != nil {
			return err
		}
		e.outf("%s", conf)
		return nil
	}
	if *journal {
		conf, err := sandbox.Journald(w)
		if err != nil {
			return err
		}
		e.outf("%s", conf)
		return nil
	}
	if *aa {
		profile, err := sandbox.AppArmor(w)
		if err != nil {
			return err
		}
		e.outf("%s", profile)
		return nil
	}
	unit := sandbox.SystemdUnit(w, *execStart, compile.EgressTargets(res.Set, pos[0]))
	if *withAA {
		unit = strings.Replace(unit, "NoNewPrivileges=yes\n", "NoNewPrivileges=yes\nAppArmorProfile="+sandbox.AppArmorName(w)+"\n", 1)
	}
	e.outf("%s", unit)
	return nil
}

// policyContainer writes one of the three files a rootless container needs.
func policyContainer(e *Env, args []string) error {
	fs := e.flagSet("policy container", "policy container --tenant T --image HOST/REPOSITORY --exec COMMAND [--gvisor] | --launcher-profile | --nftables WORKLOAD FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	tenant := fs.String("tenant", "", "organisation the documents belong to")
	var c sandbox.Container
	fs.StringVar(&c.Image, "image", "", "repository of the image; its digest is the workload's imageDigest")
	fs.StringVar(&c.Exec, "exec", "", "command inside the container, with an absolute path")
	fs.BoolVar(&c.GVisor, "gvisor", false, "run it under gVisor ("+sandbox.RunscPath+")")
	profile := fs.Bool("launcher-profile", false, "write the profile the launcher keeps inside the container")
	nft := fs.Bool("nftables", false, "write the network rules of the workload's account, for a host without stit-agent")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *tenant == "" || len(pos) < 2 {
		return usagef("--tenant, a workload and policy files are required")
	}
	unit := c != (sandbox.Container{})
	if *profile && *nft || unit && (*profile || *nft) {
		return usagef("one file at a time: the container, --launcher-profile or --nftables")
	}
	if !*profile && !*nft && (c.Image == "" || c.Exec == "") {
		return usagef("--image and --exec are required")
	}
	res, err := compileLocal(e, *tenant, u.env, pos[1:])
	if err != nil {
		return err
	}
	w := res.Set.Workloads[pos[0]]
	if w == nil {
		return fmt.Errorf("the policy has no workload %q", pos[0])
	}
	switch {
	case *profile:
		raw, err := json.MarshalIndent(sandbox.ContainerProfile(w), "", "  ")
		if err != nil {
			return err
		}
		e.outf("%s\n", raw)
	case *nft:
		rules := sandbox.Nftables(w, compile.EgressTargets(res.Set, pos[0]))
		if rules == "" {
			return fmt.Errorf("workload %s has no account of its own (sandbox.user)", pos[0])
		}
		e.outf("%s", rules)
	default:
		text, err := sandbox.Quadlet(w, c)
		if err != nil {
			return err
		}
		e.outf("%s", text)
	}
	return nil
}

func policyPropose(e *Env, args []string) error {
	fs := e.flagSet("policy propose", "policy propose [--summary TEXT] FILE|DIR...")
	var u userFlags
	u.register(e, fs)
	summary := fs.String("summary", "", "what this revision changes")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	src, err := readSources(e, pos)
	if err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/policies", map[string]string{"source": src, "summary": *summary}, false, &out)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Code == "policy_invalid" && !s.json {
			printIssues(e, arr(ae.Body, "issues"))
		}
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	if existed, _ := out["existed"].(bool); existed {
		e.outf("revision %d has exactly this content already\n", num(out, "number"))
	} else {
		e.outf("revision %d proposed\n", num(out, "number"))
	}
	e.outf("  hash: %s\n", str(out, "hash"))
	printIssues(e, arr(out, "issues"))
	printSummary(e, out)
	e.outf("next: a security reviewer runs `stit approve policy %d --hash %s`\n", num(out, "number"), str(out, "hash"))
	return nil
}

func policyList(e *Env, args []string) error {
	s, _, err := simple(e, "policy list", "policy list", 0, 0, args)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/policies", nil, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "REVISION\tSTATE\tAUTHOR\tAPPROVALS\tCREATED\tHASH\tSUMMARY")
	for _, r := range arr(out, "revisions") {
		fmt.Fprintf(w, "%d\t%s\t%s\t%d\t%s\t%s\t%s\n", num(r, "number"), str(r, "state"), str(r, "author"), len(arr(r, "approvals")), shortTime(r["createdAt"]), str(r, "hash"), str(r, "summary"))
	}
	return w.Flush()
}

func revisionNumber(arg string) (int64, error) {
	n, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || n <= 0 {
		return 0, usagef("%q is not a revision number", arg)
	}
	return n, nil
}

func (s *session) revision(n int64) (map[string]any, []byte, error) {
	var out map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/policies/"+strconv.FormatInt(n, 10), nil, false, &out)
	return out, raw, err
}

func policyShow(e *Env, args []string) error {
	fs := e.flagSet("policy show", "policy show [--source] REVISION")
	var u userFlags
	u.register(e, fs)
	source := fs.Bool("source", false, "print only the policy source")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	n, err := revisionNumber(pos[0])
	if err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	rev, raw, err := s.revision(n)
	if err != nil {
		return err
	}
	switch {
	case *source:
		e.outf("%s", str(rev, "source"))
	case s.json:
		s.printJSON(raw)
	default:
		e.outf("revision %d (%s) by %s, %s\n  hash: %s\n", num(rev, "number"), str(rev, "state"), str(rev, "author"), shortTime(rev["createdAt"]), str(rev, "hash"))
		if sum := str(rev, "summary"); sum != "" {
			e.outf("  summary: %s\n", sum)
		}
		for _, a := range arr(rev, "approvals") {
			e.outf("  approved by %s, %s %s\n", str(a, "approver"), shortTime(a["at"]), str(a, "comment"))
		}
	}
	return nil
}

func policyRelease(e *Env, args []string) error {
	fs := e.flagSet("policy release", "policy release [--hash HASH] [--stages 5,25,100] [--expected-stable N] [--note TEXT] [--wait 2m] REVISION")
	var u userFlags
	u.register(e, fs)
	hash := fs.String("hash", "", "hash that was reviewed (default: the hash the revision has now)")
	var stages list
	fs.Var(&stages, "stages", "rollout percentages, increasing and ending at 100 (default: the control plane's)")
	expected := fs.Int64("expected-stable", -1, "revision you believe is active (0: none); a mismatch stops the release")
	note := fs.String("note", "", "note for the record")
	rollbackOf := fs.Int64("rollback-of", 0, "revision this release rolls back from")
	wait := fs.Duration("wait", 0, "wait this long for the rollout to complete (exit 1 when it halts or the time passes)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	n, err := revisionNumber(pos[0])
	if err != nil {
		return err
	}
	body := map[string]any{"revision": n, "note": *note}
	var percentages []int
	for _, st := range stages {
		p, err := strconv.Atoi(st)
		if err != nil {
			return usagef("--stages takes percentages, for example 5,25,100")
		}
		percentages = append(percentages, p)
	}
	if len(percentages) > 0 {
		body["stages"] = percentages
	}
	if *expected >= 0 {
		body["expectedStable"] = *expected
	}
	if *rollbackOf > 0 {
		body["rollbackOf"] = *rollbackOf
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	if *hash == "" {
		rev, _, err := s.revision(n)
		if err != nil {
			return err
		}
		*hash = str(rev, "hash")
	}
	body["hash"] = *hash
	var rel map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/releases", body, false, &rel)
	if err != nil {
		return err
	}
	id := str(rel, "id")
	if *wait <= 0 {
		if s.json {
			s.printJSON(raw)
			return nil
		}
		e.outf("release %s of revision %d started (%s)\n", id, n, str(rel, "state"))
		return nil
	}
	deadline := e.Now().Add(*wait)
	for {
		var view map[string]any
		raw, _, err = s.call(http.MethodGet, "/v1/releases/"+url.PathEscape(id), nil, false, &view)
		if err != nil {
			return err
		}
		r := obj(view, "release")
		switch str(r, "state") {
		case "completed":
			if s.json {
				s.printJSON(raw)
			} else {
				e.outf("release %s of revision %d completed on %d instances\n", id, n, len(arr(view, "instances")))
			}
			return nil
		case "halted":
			if s.json {
				s.printJSON(raw)
			}
			return &exitError{code: 1, msg: fmt.Sprintf("release %s halted: %s", id, str(r, "reason"))}
		}
		if !e.Now().Before(deadline) {
			if s.json {
				s.printJSON(raw)
			}
			return &exitError{code: 1, msg: fmt.Sprintf("release %s is still rolling out at %d%% after %s", id, num(view, "percent"), *wait)}
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func policyHalt(e *Env, args []string) error {
	fs := e.flagSet("policy halt", "policy halt [--reason TEXT] RELEASE")
	var u userFlags
	u.register(e, fs)
	reason := fs.String("reason", "", "reason for the record")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var rel map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/releases/"+url.PathEscape(pos[0])+"/halt", map[string]string{"reason": *reason}, false, &rel)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("release %s is %s: %s\n", str(rel, "id"), str(rel, "state"), str(rel, "reason"))
	return nil
}

// ---- stit approve ----------------------------------------------------------

func approvePolicy(e *Env, args []string) error {
	fs := e.flagSet("approve policy", "approve policy (--hash HASH | --yes) [--comment TEXT] REVISION")
	var u userFlags
	u.register(e, fs)
	hash := fs.String("hash", "", "the hash you reviewed; the approval is valid for nothing else")
	yes := fs.Bool("yes", false, "approve whatever hash the revision has now, without stating it")
	comment := fs.String("comment", "", "comment for the record")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	n, err := revisionNumber(pos[0])
	if err != nil {
		return err
	}
	if *hash == "" && !*yes {
		return usagef("state the hash you reviewed with --hash (see `stit policy show %d`), or pass --yes", n)
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	key, err := s.deviceKey()
	if err != nil {
		return err
	}
	if *hash == "" {
		rev, _, err := s.revision(n)
		if err != nil {
			return err
		}
		*hash = str(rev, "hash")
	}
	var me map[string]any
	if _, _, err := s.call(http.MethodGet, "/v1/me", nil, false, &me); err != nil {
		return err
	}
	// The signature is what the independent signer verifies; the control
	// plane only stores it.
	sig := signer.SignApproval(str(me, "tenant"), s.env, *hash, key)
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/policies/"+strconv.FormatInt(n, 10)+"/approvals", map[string]string{"hash": *hash, "comment": *comment, "signature": sig}, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("revision %d approved by %s\n  hash: %s\n  signed with device key %s\n", n, str(me, "subject"), *hash, jose.Thumbprint(key.Public().(ed25519.PublicKey)))
	return nil
}

func approveOperation(e *Env, args []string) error {
	fs := e.flagSet("approve operation", "approve operation --workload W --resource-type T --resource-id ID --amount N --intent ID --requester SUBJECT [--params JSON] OPERATION")
	var u userFlags
	u.register(e, fs)
	workload := fs.String("workload", "", "application that will execute the operation")
	rtype := fs.String("resource-type", "", "type of the object, for example order")
	rid := fs.String("resource-id", "", "id of the object")
	amount := fs.Int64("amount", 0, "amount in minor units")
	intent := fs.String("intent", "", "intent id of the business effect")
	requester := fs.String("requester", "", "person the operation runs for")
	params := fs.String("params", "", "exact parameters of the operation as JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	if *workload == "" || *rtype == "" || *rid == "" || *intent == "" || *requester == "" || *amount <= 0 {
		return usagef("--workload, --resource-type, --resource-id, --intent, --requester and a positive --amount are required")
	}
	body := map[string]any{"workload": *workload, "resource": map[string]string{"type": *rtype, "id": *rid}, "amount": *amount, "intent": *intent, "requester": *requester}
	if *params != "" {
		if !json.Valid([]byte(*params)) {
			return usagef("--params is not JSON")
		}
		body["params"] = json.RawMessage(*params)
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/operations/"+url.PathEscape(pos[0])+"/approvals", body, true, &out)
	if err != nil {
		return err
	}
	if page := str(out, "url"); page != "" {
		// The key signs on a page of its own; this command only waits.
		e.errf("compare and approve it here, with your key:\n  %s\n", page)
		id := str(out, "request")
		for str(out, "state") == "pending" {
			time.Sleep(2 * time.Second)
			out = nil
			if raw, _, err = s.call(http.MethodGet, "/v1/operation-approvals/"+url.PathEscape(id), nil, false, &out); err != nil {
				return err
			}
		}
		if state := str(out, "state"); state != "approved" {
			return fmt.Errorf("the operation was not approved: the request is %s", state)
		}
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	c := obj(out, "claims")
	e.errf("approved %s on %s for %s, amount %d, valid until %s\n", pos[0], *rid, *requester, *amount, time.Unix(num(c, "exp"), 0).Local().Format("15:04:05"))
	// Only the approval goes to standard output, so it can be piped.
	e.outf("%s\n", str(out, "approval"))
	return nil
}

// ---- stit sessions / revoke -------------------------------------------------

func sessionsList(e *Env, args []string) error {
	fs := e.flagSet("sessions list", "sessions list [--state active|expired|revoked]")
	var u userFlags
	u.register(e, fs)
	state := fs.String("state", "", "only sessions in this state")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	switch *state {
	case "", "active", "expired", "revoked":
	default:
		return usagef("--state is active, expired or revoked")
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	path := "/v1/sessions"
	if *state != "" {
		path += "?state=" + *state
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodGet, path, nil, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "SESSION\tSTATE\tSUBJECT\tSERVICE\tPURPOSE\tSTARTED\tEXPIRES")
	for _, x := range arr(out, "sessions") {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", str(x, "id"), str(x, "state"), str(x, "subject"), str(x, "service"), str(x, "purpose"), shortTime(x["startedAt"]), shortTime(x["expiresAt"]))
	}
	return w.Flush()
}

// revokeCommand implements both revocation commands.
func revokeCommand(e *Env, name, synopsis, what string, args []string) error {
	fs := e.flagSet(name, synopsis)
	inUse := false
	if what == "key" {
		fs.BoolVar(&inUse, "in-use", false, "also when it is the key that signs now: nobody gets a session until another one does")
	}
	var u userFlags
	u.register(e, fs)
	reason := fs.String("reason", "", "why (kept in the audit trail)")
	incident := fs.String("incident", "", "incident id this belongs to")
	wait := fs.Duration("wait", 0, "wait until every enforcement point confirmed the revocation (needs an administrative role)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	names := 1
	if what == "everything" {
		names = 0
	}
	if err := want(fs, pos, names, names); err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	body := map[string]any{"reason": *reason, "incident": *incident}
	path, said := "/v1/recovery/reconcile", "everything issued so far is"
	if what == "everything" {
		body["everything"] = true
	} else {
		path, said = "/v1/"+what+"s/"+url.PathEscape(pos[0])+"/revoke", what+" "+pos[0]
	}
	if inUse {
		body["inUse"] = true
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, path, body, false, &out)
	if err != nil {
		return err
	}
	epoch := num(out, "epoch")
	if s.json {
		s.printJSON(raw)
	} else {
		e.outf("%s revoked (revocation epoch %d)\n", said, epoch)
	}
	if *wait <= 0 {
		return nil
	}
	// A revocation is done when every enforcement point holds it.
	deadline := e.Now().Add(*wait)
	for {
		var st map[string]any
		if _, _, err := s.call(http.MethodGet, "/v1/revocations?epoch="+strconv.FormatInt(epoch, 10), nil, false, &st); err != nil {
			return err
		}
		if done, _ := st["complete"].(bool); done {
			e.outf("confirmed by all %d enforcement points\n", len(strs(st, "confirmed")))
			return nil
		}
		if !e.Now().Before(deadline) {
			return &exitError{code: 1, msg: "not yet confirmed by: " + strings.Join(strs(st, "pending"), ", ")}
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func revokeSession(e *Env, args []string) error {
	return revokeCommand(e, "revoke session", "revoke session [--reason TEXT] [--incident ID] [--wait 30s] SESSION", "session", args)
}

func revokeSubject(e *Env, args []string) error {
	return revokeCommand(e, "revoke subject", "revoke subject [--reason TEXT] [--incident ID] [--wait 30s] SUBJECT", "subject", args)
}

func revokeKey(e *Env, args []string) error {
	return revokeCommand(e, "revoke key", "revoke key [--in-use] [--reason TEXT] [--incident ID] [--wait 30s] KEY-ID", "key", args)
}

func revokeWorkload(e *Env, args []string) error {
	return revokeCommand(e, "revoke workload", "revoke workload [--reason TEXT] [--incident ID] [--wait 30s] WORKLOAD", "workload", args)
}

func revokeEverything(e *Env, args []string) error {
	return revokeCommand(e, "revoke everything", "revoke everything --reason TEXT [--incident ID] [--wait 30s]", "everything", args)
}

// ---- stit audit ------------------------------------------------------------

// ---- stit instances ----------------------------------------------------------

// instancesOfflinePackage writes what a sync would have brought to an
// instance that has no path to the control plane: a fresh bundle and the
// current revocation list. The operator carries the file to the site and
// drops it into the connector's offline inbox; it is refused there once
// older than the connector allows.
func instancesOfflinePackage(e *Env, args []string) error {
	fs := e.flagSet("instances offline-package", "instances offline-package -o FILE INSTANCE")
	var u userFlags
	u.register(e, fs)
	out := fs.String("o", "", "file to write (name it <anything>.stit-offline.json)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 1, 1); err != nil {
		return err
	}
	if *out == "" || !strings.HasSuffix(*out, ".stit-offline.json") {
		return usagef("-o must name a file ending in .stit-offline.json")
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	raw, _, err := s.call(http.MethodPost, "/v1/instances/"+url.PathEscape(pos[0])+"/offline-package", nil, false, nil)
	if err != nil {
		return err
	}
	if err := private.Write(*out, raw, os.O_TRUNC); err != nil {
		return err
	}
	e.outf("offline package for %s written to %s\n", pos[0], *out)
	return nil
}

// instancesDependencies shows what host agents saw the workloads connect to.
func instancesDependencies(e *Env, args []string) error {
	fs := e.flagSet("instances dependencies", "instances dependencies")
	var u userFlags
	u.register(e, fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/dependencies", nil, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "WORKLOAD\tDESTINATION\tSERVICE\tSTATE\tHOSTS\tLAST SEEN")
	for _, x := range arr(out, "dependencies") {
		service := str(x, "service")
		if service == "" {
			service = "-"
		}
		to := net.JoinHostPort(str(x, "address"), strconv.FormatInt(int64(num(x, "port")), 10))
		if proto := str(x, "proto"); proto != "" {
			to += "/" + proto
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n", str(x, "workload"), to, service, str(x, "state"), len(arr(x, "sources")), shortTime(x["lastSeen"]))
	}
	return w.Flush()
}

// instancesList shows the enforcement points of an environment. A release
// is rolled out to the instances known when it starts, so this is what to
// look at before `stit policy release`; --wait blocks until enough of them
// have reported.
func instancesList(e *Env, args []string) error {
	fs := e.flagSet("instances list", "instances list [--wait N [--timeout 30s]]")
	var u userFlags
	u.register(e, fs)
	wait := fs.Int("wait", 0, "wait until at least this many instances are healthy or pending")
	timeout := fs.Duration("timeout", 30*time.Second, "how long --wait waits")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	if *wait < 0 || *timeout <= 0 {
		return usagef("--wait and --timeout must be positive")
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	deadline := e.Now().Add(*timeout)
	var out map[string]any
	var raw []byte
	for {
		if raw, _, err = s.call(http.MethodGet, "/v1/instances", nil, false, &out); err != nil {
			return err
		}
		alive := 0
		for _, x := range arr(out, "instances") {
			if h := str(x, "health"); h == "healthy" || h == "pending" {
				alive++
			}
		}
		if alive >= *wait {
			break
		}
		if !e.Now().Before(deadline) {
			return fmt.Errorf("only %d of %d instances have reported after %s", alive, *wait, *timeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "NAME\tKIND\tSITE\tHEALTH\tREVISION\tVERSION\tLAST SEEN")
	for _, x := range arr(out, "instances") {
		site := str(x, "site")
		if site == "" {
			site = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", str(x, "name"), str(x, "kind"), site, str(x, "health"), num(x, "revision"), str(x, "version"), shortTime(x["lastSeen"]))
	}
	return w.Flush()
}

func auditVerify(e *Env, args []string) error {
	fs := e.flagSet("audit verify", "audit verify | audit verify --offline --database-url URL (--anchor-dir DIR | --anchor-s3 URL --anchor-region R) --trust trust.json --tenant T")
	var u userFlags
	u.register(e, fs)
	offline := fs.Bool("offline", false, "verify directly against the database and the anchored checkpoints, without the control plane")
	dbURL := fs.String("database-url", e.Getenv("STIT_DATABASE_URL"), "PostgreSQL URL of the control plane's database (env STIT_DATABASE_URL)")
	anchorDir := fs.String("anchor-dir", "", "directory with the anchored checkpoints")
	anchorS3 := fs.String("anchor-s3", "", "URL of the bucket with them (credentials in STIT_AUDIT_S3_ACCESS_KEY and STIT_AUDIT_S3_SECRET_KEY)")
	anchorRegion := fs.String("anchor-region", "us-east-1", "region of the bucket")
	anchorPrefix := fs.String("anchor-prefix", "", "prefix of the objects in the bucket")
	anchorCA := fs.String("anchor-ca", "", "CA of the bucket's certificate (default: the system's)")
	trustFile := fs.String("trust", "", "trust file (pins the audit key)")
	tenant := fs.String("tenant", "", "organisation to verify")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, pos, 0, 0); err != nil {
		return err
	}
	var res audit.Result
	anchored := true
	if *offline {
		if *dbURL == "" || (*anchorDir == "") == (*anchorS3 == "") || *trustFile == "" || *tenant == "" {
			return usagef("--offline needs --database-url, --trust, --tenant and one of --anchor-dir and --anchor-s3")
		}
		t, err := keys.LoadTrust(*trustFile)
		if err != nil {
			return err
		}
		root, err := t.AuditRoot()
		if err != nil {
			return err
		}
		if len(root.Keys) == 0 {
			return fmt.Errorf("%s pins no audit key", *trustFile)
		}
		ctx := context.Background()
		pg, err := store.OpenPostgres(ctx, *dbURL)
		if err != nil {
			return errors.New("cannot connect to PostgreSQL (check the URL and the credentials)")
		}
		defer pg.Close()
		var events []store.AuditEvent
		var through int64
		var boundary string
		if err := pg.Tx(ctx, *tenant, func(tx store.Tx) error {
			// What retention deleted is vouched for by a checkpoint.
			if through, boundary, err = tx.AuditRetention(); err != nil {
				return err
			}
			events, err = tx.ListAudit(store.AuditQuery{})
			return err
		}); err != nil {
			return err
		}
		var anchor audit.Anchor = &audit.FileAnchor{Dir: *anchorDir}
		if *anchorS3 != "" {
			if !strings.HasPrefix(*anchorS3, "https://") {
				return usagef("--anchor-s3 must be an https URL")
			}
			var ca []byte
			if *anchorCA != "" {
				if ca, err = os.ReadFile(*anchorCA); err != nil {
					return err
				}
			}
			client, err := audit.S3Client(ca)
			if err != nil {
				return err
			}
			anchor = &audit.S3Anchor{URL: *anchorS3, Region: *anchorRegion, Prefix: *anchorPrefix, Client: client,
				AccessKey: e.Getenv("STIT_AUDIT_S3_ACCESS_KEY"), SecretKey: e.Getenv("STIT_AUDIT_S3_SECRET_KEY")}
		}
		cps, err := anchor.List(ctx, *tenant)
		if err != nil {
			return err
		}
		res = audit.VerifyFrom(events, cps, root, *tenant, through, boundary)
		if u.json {
			raw, _ := json.MarshalIndent(map[string]any{"result": res, "anchored": true}, "", "  ")
			e.outf("%s\n", raw)
		}
	} else {
		s, err := open(e, &u)
		if err != nil {
			return err
		}
		var out struct {
			Result   audit.Result `json:"result"`
			Anchored bool         `json:"anchored"`
		}
		raw, _, err := s.call(http.MethodGet, "/v1/audit/verify", nil, false, &out)
		if err != nil {
			return err
		}
		res, anchored = out.Result, out.Anchored
		if s.json {
			s.printJSON(raw)
		}
	}
	if !u.json {
		e.outf("%d events up to sequence %d, %d checkpoints\n", res.Events, res.LastSeq, res.Checkpoints)
		if !anchored {
			e.outf("note: the control plane has no audit anchor; only the internal consistency of the chain was checked\n")
		}
	}
	if !res.OK {
		return &exitError{code: 1, msg: "the audit trail does NOT verify: " + res.Problem}
	}
	if !u.json {
		e.outf("the audit trail verifies\n")
	}
	return nil
}

func auditCheckpoint(e *Env, args []string) error {
	s, _, err := simple(e, "audit checkpoint", "audit checkpoint", 0, 0, args)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPost, "/v1/audit/checkpoint", map[string]any{}, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	cp := obj(out, "checkpoint")
	if cp == nil {
		e.outf("the audit chain is empty; nothing to anchor\n")
		return nil
	}
	e.outf("checkpoint anchored at sequence %d (%s)\n", num(cp, "seq"), str(cp, "hash"))
	return nil
}
