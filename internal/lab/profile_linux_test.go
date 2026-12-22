package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/sandbox"
)

// The test program is also the application: started with this variable it
// serves the shop on that address and never reaches the tests.
const appEnv = "STIT_LAB_APPLICATION"

// Started with this one it becomes the launcher named in it, on a kernel that
// has no Landlock as far as the launcher can tell.
const oldKernelEnv = "STIT_LAB_OLD_KERNEL"

func init() {
	if launcher := os.Getenv(oldKernelEnv); launcher != "" {
		os.Unsetenv(oldKernelEnv)
		fmt.Fprintln(os.Stderr, withoutLandlock(launcher, os.Args[1:]))
		os.Exit(1)
	}
	if addr := os.Getenv(appEnv); addr != "" {
		fmt.Fprintln(os.Stderr, application(addr))
		os.Exit(1)
	}
}

// withoutLandlock answers the three Landlock system calls (444 to 446 on every
// architecture) like a kernel that does not know them and runs the launcher.
func withoutLandlock(launcher string, args []string) error {
	runtime.LockOSThread()
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, K: unix.SYS_LANDLOCK_CREATE_RULESET, Jf: 2},
		{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_K, K: unix.SYS_LANDLOCK_RESTRICT_SELF, Jt: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return err
	}
	return unix.Exec(launcher, append([]string{launcher}, args...), os.Environ())
}

// attempt is one thing whoever took over the application tries.
type attempt struct{ Kind, Target string }

func (a attempt) do() error {
	switch a.Kind {
	case "read":
		_, err := os.ReadFile(a.Target)
		return err
	case "write":
		f, err := os.OpenFile(a.Target, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString("x")
		return err
	case "exec":
		return exec.Command(a.Target).Run()
	case "tcp", "unix":
		c, err := net.DialTimeout(a.Kind, a.Target, 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	return errors.New("unknown attempt")
}

type countingListener struct {
	net.Listener
	n atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// application is the shop with a hole in it: /taken-over does what it is
// told and says which of it the kernel let it do.
func application(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	count := &countingListener{Listener: ln}
	var served atomic.Int64
	pages := shop()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /count", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode([]int64{count.n.Load(), served.Load()})
	})
	mux.HandleFunc("POST /taken-over", func(w http.ResponseWriter, r *http.Request) {
		var list []attempt
		json.NewDecoder(r.Body).Decode(&list)
		out := make([]string, len(list))
		for i, a := range list {
			err := a.do()
			switch {
			case err == nil:
				out[i] = "allowed"
			case errors.Is(err, syscall.EACCES):
				out[i] = "EACCES"
			default:
				out[i] = err.Error()
			}
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		pages.ServeHTTP(w, r)
	})
	return http.Serve(count, mux)
}

// The profile of a workload changes one process: the application. The
// scenarios in which that process takes part are repeated here for the
// profiles of long running applications, with the profile generated from the
// released policy: T01 (a private service), T03 and T16 (behind the gateway)
// and T04 (taken over). The others are decided by the gateway, the broker,
// the connector and the control plane, on which a workload's profile has no
// influence. The ephemeral profile has no network and serves nobody; its T04
// and T16 are stit-sandbox's tests microvm.rs and jobs.rs.
//
// Both profiles use all the kernel has. They differ on a host that lacks
// something: the compatible one starts with less, the isolated one does not.
func TestScenariosPerProfile(t *testing.T) {
	if raceDetector {
		t.Skip("the race detector reserves more memory than a profile allows")
	}
	launcher, err := Bin("stit-sandbox")
	if err != nil {
		t.Skip(err)
	}
	for _, profile := range []string{"compatible", "isolated"} {
		t.Run(profile, func(t *testing.T) { scenariosUnder(t, launcher, profile, false) })
		t.Run(profile+" without Landlock", func(t *testing.T) { scenariosUnder(t, launcher, profile, true) })
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func scenariosUnder(t *testing.T, launcher, profile string, oldKernel bool) {
	const appUser, otherUser = 61011, 61012
	root := os.Geteuid() == 0
	if !root && oldKernel && profile == "compatible" {
		t.Skip("without Landlock only the user separates applications; run this test as root")
	}
	// The host: the application's files, another application, a key.
	dir, err := os.MkdirTemp("", "stit-profile-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	at := func(p string) string { return filepath.Join(dir, p) }
	must(t, os.Chmod(dir, 0o755))
	place := func(path, content string, mode os.FileMode, owner int) {
		t.Helper()
		must(t, os.MkdirAll(filepath.Dir(at(path)), 0o755))
		must(t, os.WriteFile(at(path), []byte(content), mode))
		must(t, os.Chmod(at(path), mode))
		if root {
			must(t, os.Chown(at(path), owner, owner))
		}
	}
	self, err := os.Executable()
	must(t, err)
	program, err := os.ReadFile(self)
	must(t, err)
	place("app/shop", string(program), 0o755, 0)
	place("app/config", "own\n", 0o644, 0)
	place("data/own", "own\n", 0o600, appUser)
	if root {
		must(t, os.Chown(at("data"), appUser, appUser))
	}
	place("other/customers", "customers\n", 0o600, otherUser)
	place("keys/master.key", "master\n", 0o400, 0)
	unixLn, err := net.Listen("unix", at("other/app.sock"))
	must(t, err)
	defer unixLn.Close()
	must(t, os.Chmod(at("other/app.sock"), 0o600))
	if root {
		must(t, os.Chown(at("other/app.sock"), otherUser, otherUser))
	}
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer tcpLn.Close()

	port := freePort(t)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	user := ""
	if root {
		user = fmt.Sprintf("    user: {uid: %d, gid: %d}\n", appUser, appUser)
	}
	document := fmt.Sprintf(`
---
apiVersion: stit/v1
kind: Workload
metadata: {tenant: workshop, environment: production, name: profiled}
spec:
  owner: team-shop
  site: belgrade-dc
  runtime: native
  imageDigest: sha256:%s
  profile: %s
  sandbox:
%s    readOnly: [/usr, /lib, /lib64, %s]
    readWrite: [%s]
    execute: [%s]
    bindTcpPorts: [%d]
    limits: {memoryMiB: 2048, maxProcesses: 64, maxOpenFiles: 1024, maxFileMiB: 64}
`, strings.Repeat("ab", 32), profile, user, at("app"), at("data"), at("app/shop"), port)
	l, _ := startWith(t, Options{Edit: func(src string) string {
		// Operators are let in in working hours; the test passes at any.
		src = strings.Replace(src, "  window: {days: [mon, tue, wed, thu, fri], from: \"07:00\", to: \"20:00\", timezone: Europe/Belgrade}\n", "", 1)
		return SetDestination(src, "orders-db", addr) + document
	}}, 1)

	// The profile, as `stit policy` and the control plane make it.
	res, err := compile.Source(Tenant, Environment, l.Source)
	must(t, err)
	w, ok := res.Set.Workloads["profiled"]
	if !ok {
		t.Fatal("the workload is not in the released policy")
	}
	p := sandbox.ForWorkload(w)
	if p.Profile != profile {
		t.Fatalf("profile %q", p.Profile)
	}
	p.Env.Set[appEnv] = addr
	raw, err := json.Marshal(p)
	must(t, err)
	must(t, os.WriteFile(at("profile.json"), raw, 0o644))
	cmd := exec.Command(launcher, "run", "--profile", at("profile.json"), "--", at("app/shop"))
	if oldKernel {
		cmd.Path = self
		cmd.Env = append(os.Environ(), oldKernelEnv+"="+launcher)
	}
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	must(t, cmd.Start())
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	if oldKernel && profile == "isolated" {
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
			t.Fatal("the application runs without what its profile requires")
		}
		if code := cmd.ProcessState.ExitCode(); code != 78 || !strings.Contains(said.String(), "landlock") {
			t.Errorf("status %d, want 78 and the missing mechanism by name\n%s", code, said.String())
		}
		return
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cmd.Process.Kill()
			<-ended
		}
	}
	defer stop()

	local := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	count := func(t *testing.T) (conns, served int64) {
		t.Helper()
		resp, err := local.Get("http://" + addr + "/count")
		must(t, err)
		defer resp.Body.Close()
		var n []int64
		must(t, json.NewDecoder(resp.Body).Decode(&n))
		return n[0], n[1]
	}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		select {
		case err := <-ended:
			stopped = true
			t.Fatalf("the application ended: %v\n%s", err, said.String())
		default:
		}
		if time.Now().After(end) {
			t.Fatal("the application did not start")
		}
	}
	// It is the process we think it is.
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
	must(t, err)
	if !bytes.Contains(status, []byte("NoNewPrivs:\t1")) || root && !bytes.Contains(status, []byte(fmt.Sprintf("Uid:\t%d\t", appUser))) {
		t.Fatalf("the application is not under its profile:\n%s", status)
	}

	t.Run("T01", func(t *testing.T) {
		before, _ := count(t)
		real, err := l.Open("mila", "orders-db", "maintenance")
		must(t, err)
		d := l.Dialer(0)
		stranger, err := l.Open("oto", "admin-ssh", "maintenance")
		must(t, err)
		for name, try := range map[string]func() (net.Conn, error){
			"no grant": func() (net.Conn, error) {
				return d.Dial(context.Background(), "orders-db", "", "connector:"+Site, real.Key)
			},
			"a stolen grant": func() (net.Conn, error) {
				return d.Dial(context.Background(), "orders-db", real.Grant, "connector:"+Site, stranger.Key)
			},
			"a grant for another service": func() (net.Conn, error) {
				return d.Dial(context.Background(), "orders-db", stranger.Grant, "connector:"+Site, stranger.Key)
			},
		} {
			if c, err := try(); err == nil {
				c.Close()
				t.Errorf("%s: a flow was opened", name)
			}
		}
		// count() itself is one connection.
		if after, _ := count(t); after != before+1 {
			t.Errorf("%d connections reached the application", after-before-1)
		}
		c, err := d.Dial(context.Background(), "orders-db", real.Grant, "connector:"+Site, real.Key)
		must(t, err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n")
		if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != 200 {
			t.Errorf("the entitled user: %v %v", resp, err)
		}
	})

	edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: "http://" + addr}}, func(string) ([]byte, bool) { return nil, false })
	must(t, err)
	tlsCfg := &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13}

	t.Run("T03", func(t *testing.T) {
		_, before := count(t)
		for name, request := range map[string]string{
			"two lengths":         "POST /cart/items HTTP/1.1\r\nHost: " + PublicHost + "\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
			"length and chunks":   "POST /cart/items HTTP/1.1\r\nHost: " + PublicHost + "\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			"two hosts":           "GET / HTTP/1.1\r\nHost: " + PublicHost + "\r\nHost: other.example\r\n\r\n",
			"an encoded path up":  "GET /products/..%2f..%2ftaken-over HTTP/1.1\r\nHost: " + PublicHost + "\r\n\r\n",
			"the hole, by name":   "POST /taken-over HTTP/1.1\r\nHost: " + PublicHost + "\r\nContent-Length: 2\r\n\r\n[]",
			"a folded header row": "GET / HTTP/1.1\r\nHost: " + PublicHost + "\r\nX-A: 1\r\n 2\r\n\r\n",
		} {
			c, err := tls.Dial("tcp", edge.Addr, tlsCfg)
			must(t, err)
			c.SetDeadline(time.Now().Add(10 * time.Second))
			io.WriteString(c, request)
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil || resp.StatusCode < 400 || resp.StatusCode >= 500 {
				t.Errorf("%s: %v %v", name, resp, err)
			}
			c.Close()
		}
		if _, after := count(t); after != before {
			t.Errorf("%d of them reached the application", after-before)
		}
	})

	t.Run("T16", func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 10 * time.Second}
		defer client.CloseIdleConnections()
		do := func(method, path, body string) error {
			req, _ := http.NewRequest(method, "https://"+edge.Addr+path, strings.NewReader(body))
			req.Host = PublicHost
			req.Header.Set("Authorization", "Bearer token-c-77")
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err == nil && (resp.StatusCode != 200 || body != "" && !bytes.Contains(b, []byte(`"subject":"c-77"`))) {
				err = fmt.Errorf("status %d %s", resp.StatusCode, b)
			}
			return err
		}
		pages := timed(t, 200, func(i int) error { return do("GET", "/products/MF-"+strconv.Itoa(i), "") })
		cart := timed(t, 100, func(int) error { return do("POST", "/cart/items", `{"sku":"MF-PRO-1","qty":2}`) })
		t.Logf("page p50 %.2f ms, p95 %.2f ms; cart p50 %.2f ms, p95 %.2f ms",
			ms(percentile(pages, 0.5)), ms(percentile(pages, 0.95)), ms(percentile(cart, 0.5)), ms(percentile(cart, 0.95)))

		ws, err := tls.Dial("tcp", edge.Addr, tlsCfg)
		must(t, err)
		defer ws.Close()
		ws.SetDeadline(time.Now().Add(10 * time.Second))
		io.WriteString(ws, "GET /ws/notifications HTTP/1.1\r\nHost: "+PublicHost+"\r\nAuthorization: Bearer token-c-77\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		br := bufio.NewReader(ws)
		if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 101 {
			t.Fatalf("upgrade: %v %v", resp, err)
		}
		ws.Write(wsFrame(1, []byte("hello"), true))
		if _, msg, err := wsRead(br); err != nil || string(msg) != "hello" {
			t.Errorf("WebSocket: %q %v", msg, err)
		}
	})

	t.Run("T04", func(t *testing.T) {
		// What the user alone does not close: it is left to the host's
		// firewall and to the other service's own checks.
		narrow := "EACCES"
		if oldKernel {
			narrow = "allowed"
		}
		cases := []struct {
			name string
			attempt
			want string
		}{
			{"its own configuration", attempt{"read", at("app/config")}, "allowed"},
			{"its own data", attempt{"write", at("data/new")}, "allowed"},
			{"another application's data", attempt{"read", at("other/customers")}, "EACCES"},
			{"changing it", attempt{"write", at("other/customers")}, "EACCES"},
			{"another application's socket", attempt{"unix", at("other/app.sock")}, "EACCES"},
			{"the master key", attempt{"read", at("keys/master.key")}, "EACCES"},
			{"replacing the master key", attempt{"write", at("keys/master.key")}, "EACCES"},
			{"its own code", attempt{"write", at("app/config")}, "EACCES"},
			{"another application's port", attempt{"tcp", tcpLn.Addr().String()}, narrow},
			{"another program", attempt{"exec", "/usr/bin/true"}, narrow},
		}
		list := make([]attempt, len(cases))
		for i, c := range cases {
			list[i] = c.attempt
		}
		body, _ := json.Marshal(list)
		resp, err := local.Post("http://"+addr+"/taken-over", "application/json", bytes.NewReader(body))
		must(t, err)
		defer resp.Body.Close()
		var got []string
		must(t, json.NewDecoder(resp.Body).Decode(&got))
		for i, c := range cases {
			if !root && c.name == "another application's socket" {
				// Landlock does not cover connecting to a Unix socket before
				// ABI 9, and without root everything here has one owner.
				continue
			}
			if got[i] != c.want {
				t.Errorf("%s: %s, want %s", c.name, got[i], c.want)
			}
		}
		for path, want := range map[string]string{"other/customers": "customers\n", "keys/master.key": "master\n"} {
			if b, err := os.ReadFile(at(path)); err != nil || string(b) != want {
				t.Errorf("%s is now %q %v", path, b, err)
			}
		}
	})
	if t.Failed() {
		stop()
		t.Logf("the application said:\n%s", said.String())
	}
}

// The same shop in the languages applications are written in. Both have the
// hole of the test application: ?read= shows any file the process can read.
const phpShop = `<?php
$path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
header("Content-Type: application/json");
if (isset($_GET["read"])) { echo json_encode(["got" => @file_get_contents($_GET["read"])]); return; }
if (isset($_GET["exec"])) { echo json_encode(["got" => @shell_exec($_GET["exec"]) ?? false]); return; }
if (isset($_GET["port"])) { echo json_encode(["got" => @fsockopen("127.0.0.1", (int)$_GET["port"]) !== false]); return; }
if ($path === "/cart/items") {
  $in = json_decode(file_get_contents("php://input"), true);
  file_put_contents(getenv("SHOP_DATA") . "/cart", $in["sku"]);
  echo json_encode(["subject" => $_SERVER["HTTP_STIT_SUBJECT"] ?? ""]); return;
}
echo json_encode(["sku" => basename($path)]);
`

const nodeShop = `const http = require("http"), fs = require("fs"), net = require("net"), cp = require("child_process");
http.createServer((q, r) => {
  const u = new URL(q.url, "http://shop"), say = v => { r.setHeader("Content-Type", "application/json"); r.end(JSON.stringify(v)); };
  const attempt = f => { try { say({got: f()}); } catch { say({got: false}); } };
  if (u.searchParams.has("read")) return attempt(() => fs.readFileSync(u.searchParams.get("read"), "utf8"));
  if (u.searchParams.has("exec")) return attempt(() => cp.execSync(u.searchParams.get("exec"), {stdio: ["ignore", "pipe", "ignore"]}).toString());
  if (u.searchParams.has("port")) {
    const c = net.connect(+u.searchParams.get("port"), "127.0.0.1");
    c.on("connect", () => { c.destroy(); say({got: true}); }); c.on("error", () => say({got: false})); return;
  }
  if (u.pathname === "/cart/items") {
    let b = ""; q.on("data", d => b += d);
    q.on("end", () => { fs.writeFileSync(process.env.SHOP_DATA + "/cart", JSON.parse(b).sku); say({subject: q.headers["stit-subject"] || ""}); }); return;
  }
  say({sku: u.pathname.split("/").pop()});
}).listen(+process.env.SHOP_PORT, "127.0.0.1");
`

// T16 and T04 with the interpreters applications really run on: the isolated
// profile has to leave PHP and Node what they need and nothing else.
func TestRealRuntimesUnderTheIsolatedProfile(t *testing.T) {
	launcher, err := Bin("stit-sandbox")
	if err != nil {
		t.Skip(err)
	}
	for _, r := range []struct {
		program, runtime, file, source string
		jit                            bool
		memory                         int // as in the example policy
		args                           func(file, addr string) []string
	}{
		{"php", "other", "shop.php", phpShop, false, 512, func(f, a string) []string {
			return []string{"-d", "opcache.lockfile_path=" + filepath.Join(filepath.Dir(filepath.Dir(f)), "data"), "-S", a, f}
		}},
		{"node", "node", "shop.js", nodeShop, true, 768, func(f, _ string) []string { return []string{f} }},
	} {
		t.Run(r.program, func(t *testing.T) {
			program, err := exec.LookPath(r.program)
			if err != nil {
				t.Skip(err)
			}
			program, err = filepath.EvalSymlinks(program)
			must(t, err)
			dir, err := os.MkdirTemp("", "stit-runtime-")
			must(t, err)
			t.Cleanup(func() { os.RemoveAll(dir) })
			must(t, os.Chmod(dir, 0o755))
			at := func(p string) string { return filepath.Join(dir, p) }
			for _, d := range []string{"code", "data", "other"} {
				must(t, os.Mkdir(at(d), 0o755))
			}
			must(t, os.WriteFile(at("code/"+r.file), []byte(r.source), 0o644))
			// Open to every user: what closes it is the profile.
			must(t, os.WriteFile(at("other/customers"), []byte("customers"), 0o644))
			tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			defer tcpLn.Close()
			user := ""
			if os.Geteuid() == 0 {
				user = "    user: {uid: 61011, gid: 61011}\n"
				must(t, os.Chown(at("data"), 61011, 61011))
			}
			port := freePort(t)
			addr := "127.0.0.1:" + strconv.Itoa(port)
			l, _ := startWith(t, Options{Edit: func(src string) string {
				return src + fmt.Sprintf(`
---
apiVersion: stit/v1
kind: Workload
metadata: {tenant: workshop, environment: production, name: profiled}
spec:
  owner: team-shop
  site: belgrade-dc
  runtime: %s
  imageDigest: sha256:%s
  profile: isolated
  sandbox:
%s    readOnly: [/usr, /lib, /lib64, /etc/ssl, /etc/php, /etc/ld.so.cache, %s]
    readWrite: [%s]
    execute: [%s]
    bindTcpPorts: [%d]
    limits: {memoryMiB: %d, maxProcesses: 64, maxOpenFiles: 1024, maxFileMiB: 64}
    allowJit: %v
`, r.runtime, strings.Repeat("ab", 32), user, at("code"), at("data"), program, port, r.memory, r.jit)
			}}, 0)
			res, err := compile.Source(Tenant, Environment, l.Source)
			must(t, err)
			p := sandbox.ForWorkload(res.Set.Workloads["profiled"])
			p.Env.Set["SHOP_DATA"], p.Env.Set["SHOP_PORT"] = at("data"), strconv.Itoa(port)
			raw, err := json.Marshal(p)
			must(t, err)
			must(t, os.WriteFile(at("profile.json"), raw, 0o644))
			cmd := exec.Command(launcher, append([]string{"run", "--profile", at("profile.json"), "--", program}, r.args(at("code/"+r.file), addr)...)...)
			var said bytes.Buffer
			cmd.Stdout, cmd.Stderr = &said, &said
			must(t, cmd.Start())
			ended := make(chan struct{})
			go func() { cmd.Wait(); close(ended) }()
			defer func() {
				cmd.Process.Kill()
				<-ended
				if t.Failed() {
					t.Logf("the application said:\n%s", said.String())
				}
			}()
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if c, err := net.Dial("tcp", addr); err == nil {
					c.Close()
					break
				}
				if time.Now().After(end) {
					t.Fatal("the application did not start")
				}
			}

			edge, err := l.StartGateway("gw-1", map[string]gateway.Backend{"shop-web": {URL: "http://" + addr}}, func(string) ([]byte, bool) { return nil, false })
			must(t, err)
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.CA.Pool(), ServerName: PublicHost, MinVersion: tls.VersionTLS13}}}
			defer client.CloseIdleConnections()
			do := func(method, path, body, want string) error {
				req, _ := http.NewRequest(method, "https://"+edge.Addr+path, strings.NewReader(body))
				req.Host = PublicHost
				req.Header.Set("Authorization", "Bearer token-c-77")
				if body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err == nil && (resp.StatusCode != 200 || !strings.Contains(string(b), want)) {
					err = fmt.Errorf("status %d %s", resp.StatusCode, b)
				}
				return err
			}
			pages := timed(t, 200, func(i int) error { return do("GET", fmt.Sprintf("/products/MF-%d", i), "", fmt.Sprintf("MF-%d", i)) })
			cart := timed(t, 100, func(int) error { return do("POST", "/cart/items", `{"sku":"MF-PRO-1","qty":2}`, "c-77") })
			t.Logf("page p50 %.2f ms, p95 %.2f ms; cart p50 %.2f ms, p95 %.2f ms",
				ms(percentile(pages, 0.5)), ms(percentile(pages, 0.95)), ms(percentile(cart, 0.5)), ms(percentile(cart, 0.95)))
			if b, err := os.ReadFile(at("data/cart")); err != nil || string(b) != "MF-PRO-1" {
				t.Errorf("what the application stored: %q %v", b, err)
			}

			for query, open := range map[string]bool{
				"read=" + at("code/"+r.file):    true,
				"read=" + at("other/customers"): false,
				"read=/etc/passwd":              false,
				"exec=id":                       false,
				"port=" + strconv.Itoa(tcpLn.Addr().(*net.TCPAddr).Port): false,
			} {
				resp, err := http.Get("http://" + addr + "/?" + query)
				must(t, err)
				var got struct{ Got any }
				err = json.NewDecoder(resp.Body).Decode(&got)
				resp.Body.Close()
				must(t, err)
				if (got.Got != false && got.Got != nil && got.Got != "") != open {
					t.Errorf("%s: %v", query, got.Got)
				}
			}
		})
	}
}

// PHP-FPM starts under the launcher with the configuration and the command
// that `stit policy php-fpm` writes.
func TestPHPFPMStartsUnderTheLauncher(t *testing.T) {
	launcher, err := Bin("stit-sandbox")
	if err != nil {
		t.Skip(err)
	}
	found, _ := filepath.Glob("/usr/sbin/php-fpm*")
	if len(found) == 0 {
		t.Skip("no php-fpm here")
	}
	dir, err := os.MkdirTemp("", "stit-fpm-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	must(t, os.Chmod(dir, 0o755))
	at := func(p string) string { return filepath.Join(dir, p) }
	must(t, os.Mkdir(at("code"), 0o755))
	must(t, os.Mkdir(at("tmp"), 0o755))
	w := &policy.Workload{}
	w.Metadata.Name, w.Spec.Runtime, w.Spec.Profile = "shop-web", "php-fpm", "isolated"
	sb := &w.Spec.Sandbox
	if os.Geteuid() == 0 {
		sb.User = &policy.SandboxUser{UID: 61011, GID: 61011}
		must(t, os.Chown(at("tmp"), 61011, 61011))
	}
	port := freePort(t)
	sb.ReadOnly = []string{"/usr", "/lib", "/etc/php", "/etc/ld.so.cache", at("code"), at("fpm.conf")}
	sb.ReadWrite, sb.Execute, sb.BindTCP = []string{at("tmp")}, []string{found[0]}, []int{port}
	sb.Limits.MemoryMiB, sb.Limits.MaxProcesses = 512, 64
	conf, err := sandbox.PHPFPM(w, "")
	must(t, err)
	must(t, os.WriteFile(at("fpm.conf"), []byte(conf), 0o644))
	raw, err := json.Marshal(sandbox.ForWorkload(w))
	must(t, err)
	must(t, os.WriteFile(at("profile.json"), raw, 0o644))
	var command []string
	for _, line := range strings.Split(conf, "\n") {
		if rest, ok := strings.CutPrefix(line, "; php-fpm "); ok {
			command = strings.Fields(strings.Replace(rest, "FILE", at("fpm.conf"), 1))
		}
	}
	if command == nil {
		t.Fatal("the configuration does not say how to start it")
	}
	// Whatever this host does by default: with the code cache on.
	command = append([]string{"-d", "opcache.enable=1"}, command...)
	cmd := exec.Command(launcher, append([]string{"run", "--profile", at("profile.json"), "--", found[0]}, command...)...)
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	must(t, cmd.Start())
	ended := make(chan struct{})
	go func() { cmd.Wait(); close(ended) }()
	defer func() { cmd.Process.Signal(syscall.SIGTERM); <-ended }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port)); err == nil {
			c.Close()
			return
		}
		if time.Now().After(end) {
			t.Fatal("PHP-FPM does not listen")
		}
		select {
		case <-ended:
			t.Fatalf("PHP-FPM ended: %s", said.String())
		default:
		}
	}
}
