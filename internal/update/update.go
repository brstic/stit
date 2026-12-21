// Package update brings STIT's own programs up to date on a host.
//
// A release is described by a manifest that a threshold of offline release
// keys signed. The updater - a short-lived program run by a timer as root, not
// the agent - installs what the newest manifest names and nothing else. It
// remembers the highest sequence number and the highest floor it ever
// accepted: an old manifest does not come back, and no version below the
// floor runs again, whoever serves the files.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/strictjson"
)

const (
	// PayloadType of a signed manifest.
	PayloadType = "application/vnd.stit.release+json"
	// ManifestFile is its name next to the files of the release.
	ManifestFile = "manifest.json"
	maxFile      = 512 << 20
	maxManifest  = 1 << 20
)

// Reasons for refusing a manifest or a file.
var (
	ErrRollback   = errors.New("update: older than what this host has already accepted")
	ErrFloor      = errors.New("update: the version is below the lowest one allowed")
	ErrExpired    = errors.New("update: the manifest has expired")
	ErrConflict   = errors.New("update: two different manifests carry the same sequence number")
	ErrOther      = errors.New("update: the manifest is for something else")
	ErrMalformed  = errors.New("update: malformed manifest")
	ErrContent    = errors.New("update: a file is not the one in the manifest")
	ErrUnhealthy  = errors.New("update: the new version does not stay up")
	ErrFailedOnce = errors.New("update: this release failed here before; waiting for the next one")
)

// File is one program of a release.
type File struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes a release.
type Manifest struct {
	Platform string `json:"platform"` // "linux-amd64"
	Version  string `json:"version"`
	// Sequence grows with every manifest, also with one that goes back to
	// an older version on purpose.
	Sequence int64 `json:"sequence"`
	// Floor is the lowest version that may still run. It is raised when a
	// version turns out to be vulnerable.
	Floor string `json:"floor"`
	// NotAfter ends the manifest, so that a host kept away from newer ones
	// notices.
	NotAfter int64           `json:"notAfter"`
	Files    map[string]File `json:"files"`
}

var (
	versionRE = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	nameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	hashRE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Check validates the manifest's own consistency.
func (m *Manifest) Check() error {
	if !versionRE.MatchString(m.Version) || !versionRE.MatchString(m.Floor) || m.Sequence < 1 || m.Platform == "" || len(m.Files) == 0 {
		return ErrMalformed
	}
	if bundle.CompareVersions(m.Version, m.Floor) < 0 {
		return ErrFloor
	}
	for name, f := range m.Files {
		if !nameRE.MatchString(name) || !hashRE.MatchString(f.SHA256) || f.Size < 1 || f.Size > maxFile {
			return fmt.Errorf("%w: file %q", ErrMalformed, name)
		}
	}
	return nil
}

// Describe builds a manifest from files on disk.
func Describe(m Manifest, paths []string) (*Manifest, error) {
	m.Files = map[string]File{}
	for _, p := range paths {
		name := filepath.Base(p)
		if _, twice := m.Files[name]; twice {
			return nil, fmt.Errorf("%s is named twice", name)
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return nil, err
		}
		m.Files[name] = File{SHA256: sum, Size: size}
	}
	return &m, m.Check()
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// Config is the updater's configuration on a host.
type Config struct {
	// Source is an https URL or an absolute directory that holds the
	// manifest and the files.
	Source string `json:"source"`
	// Keys are the pinned release keys (id to base64url), Threshold how
	// many of them must have signed.
	Keys      map[string]string `json:"keys"`
	Threshold int               `json:"threshold"`
	// Floor is the lowest version accepted before any manifest was.
	Floor      string `json:"floor"`
	InstallDir string `json:"installDir"`
	StateDir   string `json:"stateDir"`
	// Files are the programs this host uses.
	Files []string `json:"files"`
	// Units are the systemd units to restart after a change.
	Units []string `json:"units"`
	// HealthSeconds is how long they must then stay up (default 20).
	HealthSeconds int `json:"healthSeconds"`
}

// ParseConfig decodes and checks a configuration.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	if err := strictjson.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	switch {
	case !strings.HasPrefix(c.Source, "https://") && !filepath.IsAbs(c.Source):
		return nil, errors.New("update: source must be an https URL or an absolute directory")
	case !filepath.IsAbs(c.InstallDir) || !filepath.IsAbs(c.StateDir):
		return nil, errors.New("update: installDir and stateDir must be absolute")
	case !versionRE.MatchString(c.Floor):
		return nil, errors.New("update: floor must be a version")
	case c.Threshold < 1 || c.Threshold > len(c.Keys):
		return nil, errors.New("update: threshold must be between 1 and the number of keys")
	case len(c.Files) == 0 || c.HealthSeconds < 0:
		return nil, errors.New("update: files must name at least one program")
	}
	for _, f := range c.Files {
		if !nameRE.MatchString(f) {
			return nil, fmt.Errorf("update: %q is not a program name", f)
		}
	}
	if c.HealthSeconds == 0 {
		c.HealthSeconds = 20
	}
	_, err := c.root()
	return &c, err
}

func (c *Config) root() (dsse.TrustRoot, error) {
	r := dsse.TrustRoot{Keys: map[string]ed25519.PublicKey{}, Threshold: c.Threshold}
	for id, v := range c.Keys {
		b, err := jose.UnB64(v)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return r, fmt.Errorf("update: bad public key %q", id)
		}
		r.Keys[id] = b
	}
	return r, nil
}

// State is what the host remembers.
type State struct {
	Sequence int64  `json:"sequence"`
	Hash     string `json:"hash"`
	Floor    string `json:"floor"`
	Version  string `json:"version"`
	// Previous is the version whose files are kept as <name>.previous.
	Previous string `json:"previous,omitempty"`
	// Failed is the sequence of a release that did not stay up here.
	Failed int64 `json:"failed,omitempty"`
	// Installing is the sequence whose files are being put in place. Found
	// at a start, it means the files on disk may be of two versions.
	Installing int64 `json:"installing,omitempty"`
}

// Updater performs one update.
type Updater struct {
	Config *Config
	Client *http.Client
	// Restart restarts a unit, Active reports whether it runs.
	Restart func(ctx context.Context, unit string) error
	Active  func(ctx context.Context, unit string) bool
	Clock   func() time.Time
	Log     *slog.Logger
}

// Result says what Run did.
type Result struct {
	Version string
	Changed bool
}

func (u *Updater) statePath() string { return filepath.Join(u.Config.StateDir, "update.json") }

// loadState refuses a damaged file: starting over would forget the floor.
func (u *Updater) loadState() (State, error) {
	st := State{Floor: u.Config.Floor}
	raw, err := os.ReadFile(u.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := strictjson.Unmarshal(raw, &st); err != nil || !versionRE.MatchString(st.Floor) {
		return st, fmt.Errorf("update: %s is damaged; it holds the lowest version allowed and is not replaced automatically", u.statePath())
	}
	if bundle.CompareVersions(st.Floor, u.Config.Floor) < 0 {
		st.Floor = u.Config.Floor
	}
	return st, nil
}

func (u *Updater) saveState(st State) error {
	if err := os.MkdirAll(u.Config.StateDir, 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(st, "", "  ")
	return writeFile(u.statePath(), strings.NewReader(string(raw)+"\n"), 0o600)
}

// writeFile replaces path in one step and on disk before it returns.
func writeFile(path string, r io.Reader, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := io.Copy(f, r); err != nil {
		return err
	}
	if err := errors.Join(f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (u *Updater) open(ctx context.Context, name string) (io.ReadCloser, error) {
	if filepath.IsAbs(u.Config.Source) {
		return os.Open(filepath.Join(u.Config.Source, name))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(u.Config.Source, "/")+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	resp, err := u.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("update: %s: %s", name, resp.Status)
	}
	return resp.Body, nil
}

// accept verifies a manifest against the keys and against what the host
// remembers, and returns the state that follows from it.
func (u *Updater) accept(raw []byte, st State) (*Manifest, State, error) {
	env, err := dsse.Parse(raw)
	if err != nil {
		return nil, st, err
	}
	root, err := u.Config.root()
	if err != nil {
		return nil, st, err
	}
	payload, err := env.Verify(PayloadType, root)
	if err != nil {
		return nil, st, err
	}
	var m Manifest
	if err := strictjson.Unmarshal(payload, &m); err != nil {
		return nil, st, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if err := m.Check(); err != nil {
		return nil, st, err
	}
	if m.Platform != runtime.GOOS+"-"+runtime.GOARCH {
		return nil, st, fmt.Errorf("%w: %s", ErrOther, m.Platform)
	}
	if m.Sequence < st.Sequence {
		return nil, st, ErrRollback
	}
	if m.Sequence == st.Sequence && env.Hash() != st.Hash {
		return nil, st, ErrConflict
	}
	if u.Clock().Unix() >= m.NotAfter {
		return nil, st, ErrExpired
	}
	if bundle.CompareVersions(m.Version, st.Floor) < 0 {
		return nil, st, ErrFloor
	}
	st.Sequence, st.Hash = m.Sequence, env.Hash()
	if bundle.CompareVersions(m.Floor, st.Floor) > 0 {
		st.Floor = m.Floor
	}
	return &m, st, nil
}

// Run performs one update. With check it only says whether there is one.
func (u *Updater) Run(ctx context.Context, check bool) (Result, error) {
	st, err := u.loadState()
	if err != nil {
		return Result{}, err
	}
	r, err := u.open(ctx, ManifestFile)
	if err != nil {
		return Result{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxManifest))
	r.Close()
	if err != nil {
		return Result{}, err
	}
	m, next, err := u.accept(raw, st)
	if err != nil {
		return Result{}, err
	}
	files := append([]string(nil), u.Config.Files...)
	sort.Strings(files)
	var stale []string
	for _, name := range files {
		want, ok := m.Files[name]
		if !ok {
			return Result{}, fmt.Errorf("%w: %s is not in it", ErrOther, name)
		}
		// What is installed is asked of the disk, not of the state, so an
		// interrupted update is finished and a damaged file repaired.
		if sum, _, err := hashFile(filepath.Join(u.Config.InstallDir, name)); err != nil || sum != want.SHA256 {
			stale = append(stale, name)
		}
	}
	res := Result{Version: m.Version, Changed: len(stale) > 0}
	if check {
		return res, nil
	}
	// The floor and the sequence count from here on, whether or not the
	// installation succeeds.
	if next != st {
		if err := u.saveState(next); err != nil {
			return Result{}, err
		}
	}
	if len(stale) == 0 {
		if next.Version != m.Version || next.Installing != 0 {
			next.Version, next.Installing = m.Version, 0
			return res, u.saveState(next)
		}
		return res, nil
	}
	if next.Failed == m.Sequence {
		return Result{}, ErrFailedOnce
	}
	return res, u.install(ctx, m, next, stale)
}

func (u *Updater) install(ctx context.Context, m *Manifest, st State, names []string) error {
	// Everything is here and verified before anything changes.
	at := func(name, suffix string) string { return filepath.Join(u.Config.InstallDir, name+suffix) }
	defer func() {
		for _, n := range names {
			os.Remove(at(n, ".new"))
		}
	}()
	for _, name := range names {
		r, err := u.open(ctx, name)
		if err != nil {
			return err
		}
		h, want := sha256.New(), m.Files[name]
		body := &countingReader{r: io.TeeReader(io.LimitReader(r, want.Size+1), h)}
		err = writeFile(at(name, ".new"), body, 0o755)
		r.Close()
		if err != nil {
			return err
		}
		if body.n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
			return fmt.Errorf("%w: %s", ErrContent, name)
		}
	}
	replaced := map[string]bool{}
	for _, name := range names {
		if err := os.Remove(at(name, ".previous")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Link(at(name, ""), at(name, ".previous")); err == nil {
			replaced[name] = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	old := st.Version
	if st.Installing != 0 {
		old = "" // interrupted before: there is no whole version to go back to
	}
	st.Installing = m.Sequence
	if err := u.saveState(st); err != nil {
		return err
	}
	for _, name := range names {
		if err := os.Rename(at(name, ".new"), at(name, "")); err != nil {
			return err
		}
	}
	if err := syncDir(u.Config.InstallDir); err != nil {
		return err
	}
	why := u.restart(ctx)
	st.Installing = 0
	if why == nil {
		st.Version, st.Previous = m.Version, old
		u.Log.Info("updated", "version", m.Version, "from", old, "files", names)
		return u.saveState(st)
	}
	st.Failed = m.Sequence
	// The version before comes back only if it may still run. A host that
	// never had one recorded cannot tell, and stays where it is.
	if old == "" || bundle.CompareVersions(old, st.Floor) < 0 || len(replaced) != len(names) {
		st.Version = m.Version
		return errors.Join(fmt.Errorf("%w; %q stays, the version before it (%q) must not run", ErrUnhealthy, m.Version, old), why, u.saveState(st))
	}
	for _, name := range names {
		if err := os.Rename(at(name, ".previous"), at(name, "")); err != nil {
			return errors.Join(ErrUnhealthy, why, err)
		}
	}
	return errors.Join(fmt.Errorf("%w; back to %s", ErrUnhealthy, old), why, syncDir(u.Config.InstallDir), u.saveState(st), u.restart(ctx))
}

// restart restarts the units and watches them for the configured time.
func (u *Updater) restart(ctx context.Context) error {
	for _, unit := range u.Config.Units {
		if err := u.Restart(ctx, unit); err != nil {
			return fmt.Errorf("%s: %w", unit, err)
		}
	}
	for i := 0; len(u.Config.Units) > 0 && i < u.Config.HealthSeconds; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(second):
		}
		for _, unit := range u.Config.Units {
			if !u.Active(ctx, unit) {
				return fmt.Errorf("%s is not running", unit)
			}
		}
	}
	return nil
}

// second is shortened by tests.
var second = time.Second

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
