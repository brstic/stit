package update

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
)

type host struct {
	t        *testing.T
	source   string
	u        *Updater
	keys     []*keys.Key
	now      time.Time
	restarts int
	bad      string // content of stit-agent that does not stay up
}

func newHost(t *testing.T) *host {
	second = time.Millisecond
	h := &host{t: t, source: t.TempDir(), now: time.Unix(1_800_000_000, 0), keys: []*keys.Key{keys.FromSeed("release", 1), keys.FromSeed("release", 2), keys.FromSeed("release", 3)}}
	c := &Config{Source: h.source, Threshold: 2, Keys: map[string]string{}, Floor: "0.1.0", InstallDir: t.TempDir(), StateDir: filepath.Join(t.TempDir(), "state"),
		Files: []string{"stit-agent", "stit-sandbox"}, Units: []string{"stit-agent.service"}, HealthSeconds: 2}
	for _, k := range h.keys {
		c.Keys[k.ID] = jose.B64(k.Public())
	}
	h.u = &Updater{Config: c, Clock: func() time.Time { return h.now }, Log: slog.New(slog.DiscardHandler),
		Restart: func(context.Context, string) error { h.restarts++; return nil },
		Active:  func(context.Context, string) bool { return h.bad == "" || h.installed("stit-agent") != h.bad },
	}
	return h
}

func (h *host) installed(name string) string {
	raw, _ := os.ReadFile(filepath.Join(h.u.Config.InstallDir, name))
	return string(raw)
}

func (h *host) manifest(version, floor string, seq int64) Manifest {
	h.t.Helper()
	var paths []string
	for _, n := range []string{"stit-agent", "stit-sandbox", "stit-relay"} {
		p := filepath.Join(h.source, n)
		if err := os.WriteFile(p, []byte(n+" "+version), 0o644); err != nil {
			h.t.Fatal(err)
		}
		paths = append(paths, p)
	}
	m, err := Describe(Manifest{Platform: runtime.GOOS + "-" + runtime.GOARCH, Version: version, Floor: floor, Sequence: seq, NotAfter: h.now.Add(90 * 24 * time.Hour).Unix()}, paths)
	if err != nil {
		h.t.Fatal(err)
	}
	return *m
}

func (h *host) publish(m Manifest, signers ...*keys.Key) []byte {
	h.t.Helper()
	raw, _ := json.Marshal(m)
	env := dsse.New(PayloadType, raw)
	for _, k := range signers {
		if err := env.Sign(k.ID, k.Signer()); err != nil {
			h.t.Fatal(err)
		}
	}
	h.put(env.Marshal())
	return env.Marshal()
}

func (h *host) put(raw []byte) {
	if err := os.WriteFile(filepath.Join(h.source, ManifestFile), raw, 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) run(want error) Result {
	h.t.Helper()
	r, err := h.u.Run(context.Background(), false)
	if !errors.Is(err, want) || (want == nil) != (err == nil) {
		h.t.Fatalf("got %v, want %v", err, want)
	}
	return r
}

func (h *host) state() State {
	st, err := h.u.loadState()
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func TestAnUpdateIsInstalledOnceAndRepaired(t *testing.T) {
	h := newHost(t)
	h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys[0], h.keys[1])
	if r, err := h.u.Run(context.Background(), true); err != nil || !r.Changed || h.installed("stit-agent") != "" {
		t.Fatalf("a check changed something: %+v %v", r, err)
	}
	if r := h.run(nil); !r.Changed || h.installed("stit-agent") != "stit-agent 0.2.0" || h.installed("stit-relay") != "" {
		t.Fatalf("%+v %q", r, h.installed("stit-agent"))
	}
	st, _ := os.Stat(filepath.Join(h.u.Config.InstallDir, "stit-agent"))
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	if r := h.run(nil); r.Changed || h.restarts != 1 {
		t.Fatalf("installed again: %+v, %d restarts", r, h.restarts)
	}
	os.WriteFile(filepath.Join(h.u.Config.InstallDir, "stit-sandbox"), []byte("tampered"), 0o755)
	if h.run(nil); h.installed("stit-sandbox") != "stit-sandbox 0.2.0" {
		t.Fatal("a changed program was not repaired")
	}
	if left, _ := filepath.Glob(filepath.Join(h.u.Config.InstallDir, ".*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestAnOldReleaseDoesNotComeBack(t *testing.T) {
	h := newHost(t)
	old := h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys[0], h.keys[1])
	h.run(nil)
	// 0.2.0 turns out to be vulnerable.
	h.publish(h.manifest("0.3.0", "0.3.0", 2), h.keys[0], h.keys[2])
	h.run(nil)
	h.manifest("0.2.0", "0.1.0", 1) // the old files, intact
	h.put(old)
	h.run(ErrRollback)
	// Not even with a new, properly signed manifest that forgot the floor.
	h.publish(h.manifest("0.2.0", "0.1.0", 3), h.keys[0], h.keys[1])
	h.run(ErrFloor)
	if h.installed("stit-agent") != "stit-agent 0.3.0" || h.state().Floor != "0.3.0" {
		t.Fatalf("%q, floor %s", h.installed("stit-agent"), h.state().Floor)
	}
	// Going back on purpose, above the floor, is possible.
	h.publish(h.manifest("0.4.0", "0.3.0", 4), h.keys[0], h.keys[1])
	h.run(nil)
	h.publish(h.manifest("0.3.0", "0.3.0", 5), h.keys[0], h.keys[1])
	if h.run(nil); h.installed("stit-agent") != "stit-agent 0.3.0" {
		t.Fatal("no way back")
	}
	// The memory is not optional.
	os.WriteFile(h.u.statePath(), []byte("{}garbage"), 0o600)
	if _, err := h.u.Run(context.Background(), false); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a damaged state: %v", err)
	}
}

func TestWhatIsNotAcceptedChangesNothing(t *testing.T) {
	stranger := keys.FromSeed("release", 9)
	for name, c := range map[string]struct {
		publish func(h *host)
		want    error
	}{
		"one signature": {func(h *host) { h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys[0]) }, dsse.ErrThreshold},
		"a stranger's":  {func(h *host) { h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys[0], stranger) }, dsse.ErrThreshold},
		"another platform": {func(h *host) {
			m := h.manifest("0.3.0", "0.1.0", 2)
			m.Platform = "plan9-mips"
			h.publish(m, h.keys...)
		}, ErrOther},
		"expired": {func(h *host) {
			h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys...)
			h.now = h.now.Add(91 * 24 * time.Hour)
		}, ErrExpired},
		"same number, changed": {func(h *host) { h.publish(h.manifest("0.3.0", "0.1.0", 1), h.keys...) }, ErrConflict},
		"below its own floor":  {func(h *host) { m := h.manifest("0.3.0", "0.1.0", 2); m.Floor = "0.4.0"; h.publish(m, h.keys...) }, ErrFloor},
		"a path as a name": {func(h *host) {
			m := h.manifest("0.3.0", "0.1.0", 2)
			m.Files["../x"] = m.Files["stit-agent"]
			h.publish(m, h.keys...)
		}, ErrMalformed},
		"a changed file": {func(h *host) {
			h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys...)
			os.WriteFile(filepath.Join(h.source, "stit-sandbox"), []byte("stit-sandbox 0.3.1"), 0o644)
		}, ErrContent},
		"a longer file": {func(h *host) {
			h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys...)
			os.WriteFile(filepath.Join(h.source, "stit-sandbox"), []byte("stit-sandbox 0.3.0 and more"), 0o644)
		}, ErrContent},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t)
			h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys...)
			h.run(nil)
			c.publish(h)
			h.run(c.want)
			if h.installed("stit-agent") != "stit-agent 0.2.0" || h.installed("stit-sandbox") != "stit-sandbox 0.2.0" || h.restarts != 1 {
				t.Fatalf("changed: %q %q, %d restarts", h.installed("stit-agent"), h.installed("stit-sandbox"), h.restarts)
			}
		})
	}
}

func TestAReleaseThatDoesNotStayUp(t *testing.T) {
	h := newHost(t)
	h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys...)
	h.run(nil)
	h.bad = "stit-agent 0.3.0"
	h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys...)
	h.run(ErrUnhealthy)
	if h.installed("stit-agent") != "stit-agent 0.2.0" || h.installed("stit-sandbox") != "stit-sandbox 0.2.0" {
		t.Fatal("the version before did not come back")
	}
	h.run(ErrFailedOnce) // not in a loop
	// If the version before must not run any more, it does not come back.
	h.bad = "stit-agent 0.4.0"
	h.publish(h.manifest("0.4.0", "0.4.0", 3), h.keys...)
	h.run(ErrUnhealthy)
	if h.installed("stit-agent") != "stit-agent 0.4.0" {
		t.Fatal("a vulnerable version came back because the new one failed")
	}
	h.bad = ""
	h.publish(h.manifest("0.4.1", "0.4.0", 4), h.keys...)
	h.run(nil)
}

func TestAnInterruptedUpdateIsFinished(t *testing.T) {
	h := newHost(t)
	h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys...)
	h.run(nil)
	h.publish(h.manifest("0.3.0", "0.1.0", 2), h.keys...)
	// The power went after the first of two files.
	st := h.state()
	st.Installing = 2
	if err := h.u.saveState(st); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(h.u.Config.InstallDir, "stit-agent"), []byte("stit-agent 0.3.0"), 0o755)
	h.bad = "stit-agent 0.3.0"
	h.run(ErrUnhealthy)
	// There is no whole version to return to: not half of one.
	if h.installed("stit-agent") != "stit-agent 0.3.0" || h.installed("stit-sandbox") != "stit-sandbox 0.3.0" {
		t.Fatalf("two versions at once: %q %q", h.installed("stit-agent"), h.installed("stit-sandbox"))
	}
}

func TestOverHTTPS(t *testing.T) {
	h := newHost(t)
	h.publish(h.manifest("0.2.0", "0.1.0", 1), h.keys...)
	srv := httptest.NewTLSServer(http.FileServer(http.Dir(h.source)))
	defer srv.Close()
	h.u.Config.Source, h.u.Client = srv.URL, srv.Client()
	if h.run(nil); h.installed("stit-agent") != "stit-agent 0.2.0" {
		t.Fatal("not installed")
	}
	os.Remove(filepath.Join(h.source, ManifestFile))
	if _, err := h.u.Run(context.Background(), false); err == nil {
		t.Fatal("no manifest, no error")
	}
}

func TestConfig(t *testing.T) {
	k := keys.FromSeed("release", 1)
	good := map[string]any{"source": "https://updates.example.test/stit", "keys": map[string]string{k.ID: jose.B64(k.Public())}, "threshold": 1, "floor": "0.1.0", "installDir": "/usr/local/bin", "stateDir": "/var/lib/stit/update", "files": []string{"stit-agent"}}
	parse := func(key string, v any) error {
		c := map[string]any{}
		for k, v := range good {
			c[k] = v
		}
		if key != "" {
			c[key] = v
		}
		raw, _ := json.Marshal(c)
		_, err := ParseConfig(raw)
		return err
	}
	if err := parse("", nil); err != nil {
		t.Fatal(err)
	}
	for key, v := range map[string]any{"source": "http://updates.example.test", "threshold": 2, "keys": map[string]string{"a": "AAAA"}, "floor": "latest", "installDir": "bin", "files": []string{"../sh"}, "insecure": true} {
		if parse(key, v) == nil {
			t.Errorf("%s=%v: accepted", key, v)
		}
	}
}
