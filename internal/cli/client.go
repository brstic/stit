package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/private"
)

// The proof of possession the control plane expects (internal/control
// ProofAudience and ProofHeader; a test keeps them equal).
const (
	proofAudience = "stit-control"
	proofHeader   = "Stit-Proof"
)

// devicePurpose names the device key file (device.key).
const devicePurpose = "device"

// profile is what `stit login` remembers about a control plane.
type profile struct {
	// Control is the base URL of the user API.
	Control string `json:"control"`
	// TrustDomain and CA authenticate relays (and the control plane, when
	// its certificate comes from the deployment CA).
	TrustDomain string `json:"trustDomain,omitempty"`
	CA          string `json:"ca,omitempty"`
}

// session is the state of one invocation of a user command.
type session struct {
	e       *Env
	home    string
	env     string
	json    bool
	profile profile
	token   string
	http    *http.Client
}

// userFlags registers what every user command takes.
type userFlags struct {
	home string
	env  string
	json bool
}

func (u *userFlags) register(e *Env, fs *flag.FlagSet) {
	fs.StringVar(&u.home, "home", e.Getenv("STIT_HOME"), "directory with the sign-in and the device key (env STIT_HOME; default ~/.config/stit)")
	fs.StringVar(&u.env, "env", "production", "environment")
	fs.BoolVar(&u.json, "json", false, "print the API response as JSON")
}

func homeDir(e *Env, flagValue string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	// The same place on every platform, as documented.
	if h := e.Getenv("HOME"); h != "" {
		return filepath.Join(h, ".config", "stit"), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New("cannot find a home directory; pass --home")
	}
	return filepath.Join(base, "stit"), nil
}

func (s *session) path(name string) string { return filepath.Join(s.home, name) }

func loadProfile(home string) (profile, error) {
	var p profile
	raw, err := os.ReadFile(filepath.Join(home, "profile.json"))
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(raw, &p)
}

// checkControlURL refuses to send bearer tokens over plain HTTP anywhere
// but to this machine.
func checkControlURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.User != nil {
		return "", usagef("%q is not a base URL", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", usagef("plain http is only accepted for a control plane on this machine; use https://")
		}
	default:
		return "", usagef("the control plane URL must start with https://")
	}
	return strings.TrimSuffix(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

// httpClient trusts the system roots and, in addition, the deployment CA.
func httpClient(caPEM string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if caPEM != "" && !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("the remembered CA certificate is not valid PEM")
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment,
			ForceAttemptHTTP2: true, IdleConnTimeout: 30 * time.Second},
		// The API does not redirect; following one could carry the token
		// somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// open loads the profile and the token of a signed-in user.
func open(e *Env, u *userFlags) (*session, error) {
	home, err := homeDir(e, u.home)
	if err != nil {
		return nil, err
	}
	s := &session{e: e, home: home, env: u.env, json: u.json}
	if s.profile, err = loadProfile(home); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("not signed in (no profile in %s); run `stit login` first", home)
		}
		return nil, err
	}
	if tok := e.Getenv("STIT_TOKEN"); tok != "" {
		s.token = tok
	} else {
		if err := private.Check(s.path("token")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("not signed in; run `stit login` first")
			}
			return nil, err
		}
		raw, err := os.ReadFile(s.path("token"))
		if err != nil {
			return nil, err
		}
		s.token = strings.TrimSpace(string(raw))
	}
	if s.http, err = httpClient(s.profile.CA); err != nil {
		return nil, err
	}
	return s, nil
}

// deviceKey loads the device key; it is never created implicitly.
func (s *session) deviceKey() (ed25519.PrivateKey, error) {
	return loadDeviceKey(s.home)
}

func loadDeviceKey(home string) (ed25519.PrivateKey, error) {
	k, err := keys.Load(home, devicePurpose)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("this computer has no device key; run `stit device init` and `stit device register`")
		}
		return nil, err
	}
	return k.Private, nil
}

// apiError is a refusal of the control plane with its stable code.
type apiError struct {
	Status  int
	Code    string
	Message string
	Body    map[string]any
}

func (a *apiError) Error() string {
	if a.Code == "" {
		return fmt.Sprintf("the control plane answered %d", a.Status)
	}
	msg := fmt.Sprintf("%s: %s (HTTP %d)", a.Code, a.Message, a.Status)
	switch a.Code {
	case "token_rejected", "authentication_required", "subject_revoked":
		msg += "; sign in again with `stit login`"
	case "fresh_authentication_required":
		msg += "; run `stit login` again and retry"
	case "proof_missing", "proof_invalid":
		msg += "; check the device key (`stit device init`)"
	}
	return msg
}

// call performs one API request. With proof set, a proof of possession made
// with the device key is attached. out, when not nil, receives the decoded
// body; the raw body is returned too.
func (s *session) call(method, path string, body any, proof bool, out any) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rd = bytes.NewReader(raw)
	}
	u := s.profile.Control + path
	if s.env != "" && strings.HasPrefix(path, "/v1/") {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		u += sep + "environment=" + url.QueryEscape(s.env)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if proof {
		key, err := s.deviceKey()
		if err != nil {
			return nil, 0, err
		}
		p, err := grant.Prove(s.token, proofAudience, key, s.e.Now())
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set(proofHeader, p)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("the control plane at %s cannot be reached: %w", s.profile.Control, cleanNetErr(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode >= 400 {
		ae := &apiError{Status: resp.StatusCode}
		var env struct {
			Error map[string]any `json:"error"`
		}
		if json.Unmarshal(raw, &env) == nil && env.Error != nil {
			ae.Body = env.Error
			ae.Code, _ = env.Error["code"].(string)
			ae.Message, _ = env.Error["message"].(string)
		}
		return raw, resp.StatusCode, ae
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return raw, resp.StatusCode, fmt.Errorf("unexpected answer of the control plane: %w", err)
		}
	}
	return raw, resp.StatusCode, nil
}

// cleanNetErr drops the URL from a transport error: url.Error repeats it,
// and the caller already names the host.
func cleanNetErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// printJSON writes raw indented.
func (s *session) printJSON(raw []byte) {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		s.e.Stdout.Write(raw)
		return
	}
	buf.WriteByte('\n')
	s.e.Stdout.Write(buf.Bytes())
}

func str(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func num(m map[string]any, key string) int64 {
	v, _ := m[key].(float64)
	return int64(v)
}

func obj(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

func arr(m map[string]any, key string) []map[string]any {
	l, _ := m[key].([]any)
	out := make([]map[string]any, 0, len(l))
	for _, x := range l {
		if o, ok := x.(map[string]any); ok {
			out = append(out, o)
		}
	}
	return out
}

func strs(m map[string]any, key string) []string {
	l, _ := m[key].([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
