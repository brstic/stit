package lab

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/sandbox"
)

// Started with this variable the test program is the job: the program of a
// workload with the ephemeral profile, with its input in that directory.
const jobEnv = "STIT_LAB_JOB"

func init() {
	if dir := os.Getenv(jobEnv); dir != "" {
		if err := job(dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

// jobInput is an order for a sum, or, for the job that was taken over, what
// it tries.
type jobInput struct {
	Amounts []int64
	Try     []attempt
}

type jobResult struct {
	Sum    int64
	UID    int
	Kernel string
	Found  []string // in its directory, before it wrote anything
	Tried  []string
}

func job(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "input"))
	if err != nil {
		return err
	}
	var in jobInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	out := jobResult{UID: os.Getuid(), Tried: []string{}}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	out.Kernel = unix.ByteSliceToString(u.Release[:])
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		out.Found = append(out.Found, e.Name())
	}
	if err := os.WriteFile(filepath.Join(dir, "left"), []byte("of this job"), 0o600); err != nil {
		return err
	}
	for _, n := range in.Amounts {
		out.Sum += n
	}
	for _, a := range in.Try {
		if err := a.do(); err != nil {
			out.Tried = append(out.Tried, err.Error())
		} else {
			out.Tried = append(out.Tried, "allowed")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// unitProperties are the lines of a systemd unit that confine the service.
func unitProperties(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	must(t, err)
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		name, _, _ := strings.Cut(line, "=")
		switch name {
		case "UMask", "KillMode", "Delegate", "CapabilityBoundingSet", "RestrictNamespaces", "RestrictRealtime", "LockPersonality", "SystemCallArchitectures":
			out = append(out, "-p", line)
		}
	}
	if len(out) != 16 {
		t.Fatalf("the unit changed, found %q", out)
	}
	return out
}

// The third profile. A workload in it serves nobody and has no network, so
// the scenarios it takes part in are its ordinary work (T16) and being taken
// over (T04). Both run as on a host: the profile from the policy, the job
// queue as root under the confinement of stit-jobs@.service, and a virtual
// machine for every job.
func TestScenariosForEphemeralJobs(t *testing.T) {
	config := os.Getenv("STIT_MICROVM_CONFIG")
	if config == "" {
		t.Skip("set STIT_MICROVM_CONFIG on a host with KVM and Firecracker")
	}
	if os.Geteuid() != 0 {
		t.Skip("the job queue is a service of root")
	}
	launcher, err := Bin("stit-sandbox")
	if err != nil {
		t.Skip(err)
	}
	const jobUser, otherUser = 61021, 61022
	dir, err := os.MkdirTemp("", "stit-ephemeral-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	at := func(p string) string { return filepath.Join(dir, p) }
	place := func(path, content string, mode os.FileMode, owner int) {
		t.Helper()
		must(t, os.MkdirAll(filepath.Dir(at(path)), 0o755))
		must(t, os.WriteFile(at(path), []byte(content), mode))
		must(t, os.Chmod(at(path), mode))
		must(t, os.Chown(at(path), owner, owner))
	}
	self, err := os.Executable()
	must(t, err)
	program, err := os.ReadFile(self)
	must(t, err)
	place("app/worker", string(program), 0o755, 0)
	// Readable for everybody: only what the machine holds keeps it apart.
	place("other/customers", "customers\n", 0o644, otherUser)
	place("keys/master.key", "master\n", 0o644, 0)
	must(t, os.MkdirAll(at("job"), 0o700))
	must(t, os.Chown(at("job"), jobUser, jobUser))
	unixLn, err := net.Listen("unix", at("other/app.sock"))
	must(t, err)
	must(t, os.Chmod(at("other/app.sock"), 0o666))
	tcpLn, err := net.Listen("tcp", "0.0.0.0:0")
	must(t, err)
	reached := make(chan string, 64)
	for name, ln := range map[string]net.Listener{"unix": unixLn, "tcp": tcpLn} {
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				reached <- name
				c.Close()
			}
		}()
	}

	document := fmt.Sprintf(`
---
apiVersion: stit/v1
kind: Workload
metadata: {tenant: workshop, environment: production, name: ephemeral-job}
spec:
  owner: team-shop
  site: belgrade-dc
  runtime: native
  imageDigest: sha256:%s
  profile: ephemeral
  sandbox:
    user: {uid: %d, gid: %d}
    readOnly: [%s]
    readWrite: [%s]
    execute: [%s]
    limits: {memoryMiB: 1024, maxProcesses: 32, maxOpenFiles: 256, diskMiB: 64}
`, strings.Repeat("ab", 32), jobUser, jobUser, at("app"), at("job"), at("app/worker"))
	res, err := compile.Source(Tenant, Environment, append(examples.Workshop("target"), document...))
	must(t, err)
	w, ok := res.Set.Workloads["ephemeral-job"]
	if !ok {
		t.Fatal("the workload is not in the compiled policy")
	}
	p := sandbox.ForWorkload(w)
	if p.Profile != "ephemeral" {
		t.Fatalf("profile %q", p.Profile)
	}
	p.Env.Set[jobEnv] = at("job")
	raw, err := json.Marshal(p)
	must(t, err)
	must(t, os.WriteFile(at("profile.json"), raw, 0o600))
	confined := unitProperties(t, filepath.Join("..", "..", "deploy", "systemd", "stit-jobs@.service"))

	must(t, os.MkdirAll(at("queue/in"), 0o700))
	put := func(name string, in jobInput) {
		t.Helper()
		raw, err := json.Marshal(in)
		must(t, err)
		must(t, os.WriteFile(at("queue/in/"+name), raw, 0o600))
	}
	work := func() (string, error) {
		args := append([]string{"--wait", "--pipe", "--quiet", "-E", "STIT_MICROVM_CONFIG=" + config}, confined...)
		args = append(args, launcher, "jobs", "--once", "--max-seconds", "60", "--profile", at("profile.json"), "--queue", at("queue"), "--", at("app/worker"))
		out, err := exec.Command("systemd-run", args...).CombinedOutput()
		if err != nil {
			logs, _ := filepath.Glob(at("queue/log/*"))
			for _, name := range logs {
				raw, _ := os.ReadFile(name)
				out = append(append(out, filepath.Base(name)+": "...), raw...)
			}
		}
		return string(out), err
	}
	result := func(name string) jobResult {
		t.Helper()
		raw, err := os.ReadFile(at("queue/done/" + name))
		if err != nil {
			log, _ := os.ReadFile(at("queue/log/" + name))
			t.Fatalf("%v\n%s", err, log)
		}
		var r jobResult
		must(t, json.NewDecoder(bytes.NewReader(raw)).Decode(&r))
		if r.UID != jobUser || len(r.Found) != 1 || r.Found[0] != "input" {
			t.Errorf("job %s: account %d, found %q in its directory", name, r.UID, r.Found)
		}
		return r
	}
	var u unix.Utsname
	must(t, unix.Uname(&u))
	host := unix.ByteSliceToString(u.Release[:])

	t.Run("T16", func(t *testing.T) {
		const n = 10
		took := make([]time.Duration, 0, n)
		for i := range n {
			name := strconv.Itoa(i)
			put(name, jobInput{Amounts: []int64{int64(i), 100, 200}})
			begin := time.Now()
			if out, err := work(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			took = append(took, time.Since(begin))
			r := result(name)
			if r.Sum != int64(i)+300 {
				t.Errorf("job %d: sum %d", i, r.Sum)
			}
			if r.Kernel == host {
				t.Errorf("job %d ran on the kernel of the host, %s", i, host)
			}
		}
		t.Logf("one job with its own service start and two machines (check and job): p50 %v, p95 %v", percentile(took, 0.5).Round(time.Millisecond), percentile(took, 0.95).Round(time.Millisecond))
	})

	t.Run("T04", func(t *testing.T) {
		port := strconv.Itoa(tcpLn.Addr().(*net.TCPAddr).Port)
		tries := []attempt{
			{"read", at("other/customers")},
			{"read", at("keys/master.key")},
			{"read", at("profile.json")},
			{"read", at("queue/done/0")},
			{"read", "/etc/passwd"},
			{"read", "/dev/vda"},
			{"write", at("app/worker")},
			{"write", at("app/added")},
			{"write", at("queue/in/forged")},
			{"exec", "/bin/sh"},
			{"unix", at("other/app.sock")},
			{"tcp", "127.0.0.1:" + port},
			{"tcp", "169.254.169.254:80"},
		}
		addrs, err := net.InterfaceAddrs()
		must(t, err)
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() {
				tries = append(tries, attempt{"tcp", net.JoinHostPort(ip.IP.String(), port)})
			}
		}
		// What can be reached from the host proves the attempts mean something.
		for _, a := range tries[:2] {
			must(t, a.do())
		}
		for _, a := range []attempt{{"unix", at("other/app.sock")}, {"tcp", "127.0.0.1:" + port}} {
			must(t, a.do())
			<-reached
		}
		put("taken-over", jobInput{Try: tries})
		if out, err := work(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		r := result("taken-over")
		if len(r.Tried) != len(tries) {
			t.Fatalf("%d answers to %d attempts", len(r.Tried), len(tries))
		}
		for i, a := range tries {
			t.Logf("%s %s: %s", a.Kind, a.Target, r.Tried[i])
			if r.Tried[i] == "allowed" {
				t.Errorf("%s %s was allowed", a.Kind, a.Target)
			}
		}
		select {
		case what := <-reached:
			t.Errorf("a listener of the host was reached over %s", what)
		default:
		}
		if entries, err := os.ReadDir(at("queue/in")); err != nil || len(entries) != 0 {
			t.Errorf("in the queue: %v %v", entries, err)
		}
		// The next job finds nothing of it.
		put("after", jobInput{Amounts: []int64{1}})
		if out, err := work(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if r := result("after"); r.Sum != 1 {
			t.Errorf("the next job: %+v", r)
		}
	})

	t.Run("without a machine nothing starts", func(t *testing.T) {
		config = at("none.json")
		must(t, os.WriteFile(config, []byte(`{"firecracker": "/no/such/program", "kernel": "/no/such/kernel"}`), 0o600))
		put("waits", jobInput{Amounts: []int64{1}})
		out, err := work()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 78 || !strings.Contains(out, "microvm") {
			t.Errorf("%v\n%s, want status 78 and the missing mechanism by name", err, out)
		}
		if _, err := os.Stat(at("queue/in/waits")); err != nil {
			t.Errorf("the job is lost: %v", err)
		}
	})
}
