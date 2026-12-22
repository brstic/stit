package sandbox

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brstic/stit/internal/policy"
)

func fpmWorkload(root string) *policy.Workload {
	w := &policy.Workload{}
	w.Metadata.Name = "shop-web"
	w.Spec.Runtime = "php-fpm"
	w.Spec.Sandbox = policy.Sandbox{
		ReadOnly: []string{root + "/code"}, ReadWrite: []string{root + "/uploads", root + "/tmp"},
		Execute: []string{"/usr/sbin/php-fpm"}, EnvAllow: []string{"APP_ENV"}, BindTCP: []int{9000},
		Limits: policy.SandboxLimits{MemoryMiB: 512, MaxProcesses: 64, MaxOpenFiles: 256, MaxFileMiB: 8},
	}
	return w
}

func TestPHPFPMIsBoundToItsWorkload(t *testing.T) {
	w := fpmWorkload("/srv/shop")
	conf, err := PHPFPM(w, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"listen = 127.0.0.1:9000\n", "pm.max_children = 8\n", "[memory_limit] = 64M\n", "[session.save_path] = /srv/shop/tmp\n",
		"[open_basedir] = /srv/shop/code:/srv/shop/uploads:/srv/shop/tmp\n", "env[APP_ENV] = $APP_ENV\n", "[pcre.jit] = off\n", "disable_functions"} {
		if !strings.Contains(conf, want) {
			t.Errorf("no %q in\n%s", want, conf)
		}
	}
	for name, c := range map[string]struct {
		socket string
		change func(*policy.Workload)
	}{
		"a socket elsewhere":       {"/run/php.sock", nil},
		"a socket by a detour":     {"/srv/shop/tmp/../../billing/php.sock", nil},
		"a second line in a path":  {"/srv/shop/tmp/x\nuser = root", nil},
		"another runtime":          {"", func(w *policy.Workload) { w.Spec.Runtime = "node" }},
		"no port and no socket":    {"", func(w *policy.Workload) { w.Spec.Sandbox.BindTCP = nil }},
		"no room for a worker":     {"", func(w *policy.Workload) { w.Spec.Sandbox.Limits.MaxProcesses = 1 }},
		"a path PHP would split":   {"", func(w *policy.Workload) { w.Spec.Sandbox.ReadOnly = []string{"/srv/a:/"} }},
		"nowhere to put an upload": {"", func(w *policy.Workload) { w.Spec.Sandbox.ReadWrite = nil }},
	} {
		w := fpmWorkload("/srv/shop")
		if c.change != nil {
			c.change(w)
		}
		if conf, err := PHPFPM(w, c.socket); err == nil {
			t.Errorf("%s: accepted\n%s", name, conf)
		}
	}
}

// fastCGI sends one request for a script and returns what it printed.
func fastCGI(t *testing.T, socket, script string) string {
	t.Helper()
	c, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	record := func(kind byte, body []byte) {
		h := []byte{1, kind, 0, 1, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(h[4:], uint16(len(body)))
		c.Write(append(h, body...))
	}
	record(1, []byte{0, 1, 0, 0, 0, 0, 0, 0})
	var params bytes.Buffer
	for k, v := range map[string]string{"SCRIPT_FILENAME": script, "REQUEST_METHOD": "GET", "SCRIPT_NAME": "/x.php"} {
		params.WriteByte(byte(len(k)))
		binary.Write(&params, binary.BigEndian, uint32(len(v))|1<<31)
		params.WriteString(k + v)
	}
	record(4, params.Bytes())
	record(4, nil)
	record(5, nil)
	var out bytes.Buffer
	for {
		h := make([]byte, 8)
		if _, err := io.ReadFull(c, h); err != nil {
			t.Fatalf("%v after %q", err, out.String())
		}
		body := make([]byte, int(binary.BigEndian.Uint16(h[4:]))+int(h[6]))
		if _, err := io.ReadFull(c, body); err != nil {
			t.Fatal(err)
		}
		switch h[1] {
		case 6:
			out.Write(body[:binary.BigEndian.Uint16(h[4:])])
		case 3:
			_, text, _ := strings.Cut(out.String(), "\r\n\r\n")
			return text
		}
	}
}

// A real PHP-FPM takes the configuration, and a script in it finds the
// limits in force.
func TestPHPFPMServesWithinTheLimits(t *testing.T) {
	bin := ""
	for _, pattern := range []string{"/opt/homebrew/sbin/php-fpm", "/usr/sbin/php-fpm*"} {
		if m, _ := filepath.Glob(pattern); bin == "" && len(m) > 0 {
			bin = m[0]
		}
	}
	if bin == "" {
		t.Skip("no php-fpm here")
	}
	// Short, for the socket's path; and without links, for open_basedir.
	root, err := os.MkdirTemp("/tmp", "fpm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"code", "uploads", "tmp", "billing"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(root+"/billing/secrets.env", []byte("secret"), 0o644)
	os.WriteFile(root+"/code/x.php", []byte(`<?php
$other = @file_get_contents(__DIR__ . '/../billing/secrets.env');
echo json_encode([
  'other' => $other,
  'own' => file_put_contents(__DIR__ . '/../uploads/a', 'x'),
  'shell' => function_exists('shell_exec') || function_exists('proc_open'),
  'env' => [getenv('APP_ENV'), getenv('DB_PASSWORD')],
  'memory' => ini_get('memory_limit'),
  'raise' => @ini_set('open_basedir', '/'),
]);`), 0o644)
	socket := root + "/tmp/php.sock"
	conf, err := PHPFPM(fpmWorkload(root), socket)
	if err != nil {
		t.Fatal(err)
	}
	file := root + "/fpm.conf"
	os.WriteFile(file, []byte(conf), 0o644)
	args := []string{"--nodaemonize", "--fpm-config", file}
	if os.Getuid() == 0 {
		args = append(args, "--allow-to-run-as-root")
	}
	cmd := exec.Command(bin, args...)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	cmd.Env = []string{"APP_ENV=production", "DB_PASSWORD=hunter2"}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() { cmd.Wait(); close(stopped) }()
	// Asked to end, the master ends its workers too; killed, it leaves them.
	t.Cleanup(func() { cmd.Process.Signal(syscall.SIGTERM); <-stopped })
	for i := 0; ; i++ {
		if fi, err := os.Stat(socket); err == nil {
			if fi.Mode().Perm() != 0o660 {
				t.Errorf("the socket has mode %v", fi.Mode().Perm())
			}
			break
		}
		select {
		case <-stopped:
			t.Fatalf("php-fpm ended: %s", log.String())
		case <-time.After(50 * time.Millisecond):
		}
		if i > 100 {
			t.Fatal("php-fpm does not listen")
		}
	}
	got := fastCGI(t, socket, root+"/code/x.php")
	if want := `{"other":false,"own":1,"shell":false,"env":["production",false],"memory":"64M","raise":false}`; got != want {
		t.Errorf("the script found\n%s\nnot\n%s", got, want)
	}
}
