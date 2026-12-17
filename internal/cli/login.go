package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/brstic/stit/internal/keys"
)

// DevClientID is the client id of the CLI at the development identity
// provider of `stit-control --dev`, which is mounted at DevIdPPath of the
// user API.
const (
	DevClientID = "stit-cli"
	DevIdPPath  = "/idp"
)

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("stit: entropy unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

type oidcEndpoints struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	Device        string `json:"device_authorization_endpoint"`
}

// discover reads the provider's endpoints. With strict set the document must
// name the issuer that was asked, as OpenID Connect Discovery requires.
func discover(hc *http.Client, issuer string, strict bool) (*oidcEndpoints, error) {
	resp, err := hc.Get(strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("identity provider %s cannot be reached: %w", issuer, cleanNetErr(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var d oidcEndpoints
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &d) != nil || d.Authorization == "" || d.Token == "" {
		return nil, fmt.Errorf("%s does not look like an OpenID Connect issuer (status %d)", issuer, resp.StatusCode)
	}
	if strict && strings.TrimSuffix(d.Issuer, "/") != strings.TrimSuffix(issuer, "/") {
		return nil, fmt.Errorf("the provider at %s says it is %s", issuer, d.Issuer)
	}
	return &d, nil
}

// exchange trades an authorization code for a token (PKCE, public client).
func exchange(hc *http.Client, d *oidcEndpoints, clientID, redirect, code, verifier string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID}, "redirect_uri": {redirect}, "code_verifier": {verifier}}
	resp, err := hc.PostForm(d.Token, form)
	if err != nil {
		return "", fmt.Errorf("token endpoint: %w", cleanNetErr(err))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var t struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Detail  string `json:"error_description"`
	}
	json.Unmarshal(raw, &t)
	if resp.StatusCode != http.StatusOK || t.IDToken == "" {
		if t.Error != "" {
			return "", fmt.Errorf("the identity provider refused the sign-in: %s %s", t.Error, t.Detail)
		}
		return "", fmt.Errorf("the identity provider answered %d without an ID token", resp.StatusCode)
	}
	return t.IDToken, nil
}

func authorizeURL(d *oidcEndpoints, clientID, redirect, scope, state, nonce, challenge, hint string) string {
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "scope": {scope}, "state": {state}, "nonce": {nonce},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	if hint != "" {
		q.Set("login_hint", hint)
	}
	sep := "?"
	if strings.Contains(d.Authorization, "?") {
		sep = "&"
	}
	return d.Authorization + sep + q.Encode()
}

func pkce() (verifier, challenge string) {
	verifier = randomString(48)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// devSignIn signs a named user in at the development identity provider. The
// provider answers the authorization request with a redirect that carries
// the code; nothing is opened in a browser.
func devSignIn(hc *http.Client, issuer, clientID, user string) (string, error) {
	// The development provider names itself by the address it listens on,
	// which may be spelled differently from the URL used here (localhost).
	d, err := discover(hc, issuer, false)
	if err != nil {
		return "", fmt.Errorf("%w (is the control plane running with --dev?)", err)
	}
	verifier, challenge := pkce()
	state, redirect := randomString(16), "http://127.0.0.1/callback"
	resp, err := hc.Get(authorizeURL(d, clientID, redirect, "openid", state, randomString(16), challenge, user))
	if err != nil {
		return "", cleanNetErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusFound {
		return "", fmt.Errorf("the development identity provider refused %q: %s", user, strings.TrimSpace(string(body)))
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != state {
		return "", errors.New("the development identity provider sent an unexpected redirect")
	}
	return exchange(hc, d, clientID, redirect, loc.Query().Get("code"), verifier)
}

// browserSignIn runs the authorization code flow with PKCE against the
// organisation's identity provider: the person opens the printed address,
// signs in, and the provider sends the code to a listener on loopback.
func browserSignIn(e *Env, hc *http.Client, issuer, clientID, scope string, port int, timeout time.Duration) (string, error) {
	d, err := discover(hc, issuer, true)
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}
	defer ln.Close()
	redirect := "http://" + ln.Addr().String() + "/callback"
	verifier, challenge := pkce()
	state := randomString(16)
	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		var res result
		switch {
		case q.Get("state") != state:
			res.err = errors.New("the answer does not belong to this sign-in (state mismatch)")
		case q.Get("error") != "":
			res.err = fmt.Errorf("the identity provider refused the sign-in: %s %s", q.Get("error"), q.Get("error_description"))
		case q.Get("code") == "":
			res.err = errors.New("the identity provider sent no code")
		default:
			res.code = q.Get("code")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if res.err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintln(w, "Sign-in failed. Return to the terminal.")
		} else {
			fmt.Fprintln(w, "Signed in. You can close this window and return to the terminal.")
		}
		select {
		case done <- res:
		default:
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	e.errf("Open this address in a browser to sign in:\n\n  %s\n\nWaiting for the sign-in to finish...\n", authorizeURL(d, clientID, redirect, scope, state, randomString(16), challenge, ""))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	select {
	case res := <-done:
		if res.err != nil {
			return "", res.err
		}
		return exchange(hc, d, clientID, redirect, res.code, verifier)
	case <-ctx.Done():
		return "", errors.New("timed out waiting for the sign-in")
	}
}

// deviceSignIn is the OAuth 2.0 device authorization grant (RFC 8628): the
// person confirms a short code in a browser on any device, the CLI polls
// for the token. It is the way to sign in from a machine without a browser.
func deviceSignIn(e *Env, hc *http.Client, issuer, clientID, scope string, timeout time.Duration, sleep func(time.Duration)) (string, error) {
	d, err := discover(hc, issuer, true)
	if err != nil {
		return "", err
	}
	if d.Device == "" {
		return "", fmt.Errorf("the identity provider at %s does not offer the device flow; sign in without --device, or pass --token", issuer)
	}
	for _, endpoint := range []string{d.Device, d.Token} {
		if !strings.HasPrefix(endpoint, "https://") {
			return "", fmt.Errorf("the identity provider names an endpoint that is not https: %s", endpoint)
		}
	}
	resp, err := hc.PostForm(d.Device, url.Values{"client_id": {clientID}, "scope": {scope}})
	if err != nil {
		return "", fmt.Errorf("device authorization endpoint: %w", cleanNetErr(err))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	var da struct {
		DeviceCode  string `json:"device_code"`
		UserCode    string `json:"user_code"`
		URI         string `json:"verification_uri"`
		URIComplete string `json:"verification_uri_complete"`
		ExpiresIn   int64  `json:"expires_in"`
		Interval    int64  `json:"interval"`
		Error       string `json:"error"`
		Detail      string `json:"error_description"`
	}
	json.Unmarshal(raw, &da)
	if resp.StatusCode != http.StatusOK || da.DeviceCode == "" || da.UserCode == "" || da.URI == "" {
		if da.Error != "" {
			return "", fmt.Errorf("the identity provider refused the device flow: %s %s", da.Error, da.Detail)
		}
		return "", fmt.Errorf("the identity provider answered %d to the device authorization request", resp.StatusCode)
	}
	e.errf("To sign in, open\n\n  %s\n\nand enter the code  %s\n", da.URI, da.UserCode)
	if da.URIComplete != "" {
		e.errf("\n(or open %s)\n", da.URIComplete)
	}
	e.errf("\nWaiting for the sign-in to finish...\n")
	interval := time.Duration(da.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	deadline := e.Now().Add(timeout)
	if exp := time.Duration(da.ExpiresIn) * time.Second; exp > 0 && exp < timeout {
		deadline = e.Now().Add(exp)
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {da.DeviceCode}, "client_id": {clientID}}
	for {
		sleep(interval)
		if !e.Now().Before(deadline) {
			return "", errors.New("timed out waiting for the sign-in")
		}
		resp, err := hc.PostForm(d.Token, form)
		if err != nil {
			// A network blip while the person is typing the code.
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		var t struct {
			IDToken string `json:"id_token"`
			Error   string `json:"error"`
			Detail  string `json:"error_description"`
		}
		json.Unmarshal(raw, &t)
		switch {
		case resp.StatusCode == http.StatusOK && t.IDToken != "":
			return t.IDToken, nil
		case resp.StatusCode == http.StatusOK:
			return "", errors.New("the identity provider answered without an ID token; request the openid scope")
		case t.Error == "authorization_pending":
		case t.Error == "slow_down":
			interval += 5 * time.Second
		case t.Error == "access_denied":
			return "", errors.New("the sign-in was refused")
		case t.Error == "expired_token":
			return "", errors.New("the code expired before the sign-in was finished; run `stit login` again")
		default:
			return "", fmt.Errorf("the identity provider refused the sign-in: %s %s (HTTP %d)", t.Error, t.Detail, resp.StatusCode)
		}
	}
}

func login(e *Env, args []string) error {
	fs := e.flagSet("login", "login --control URL [--trust trust.json | --ca ca.crt] (--user NAME | --token TOKEN | --issuer URL --client-id ID [--device])")
	var u userFlags
	u.register(e, fs)
	control := fs.String("control", e.Getenv("STIT_CONTROL"), "base URL of the control plane's user API (env STIT_CONTROL; remembered)")
	trustFile := fs.String("trust", "", "trust file of the deployment (remembered: trust domain and CA)")
	caFile := fs.String("ca", "", "CA certificate of the deployment, instead of --trust")
	user := fs.String("user", "", "sign in as this user at the development identity provider of `stit-control --dev`")
	token := fs.String("token", "", "use this ID token (\"-\" reads it from standard input)")
	issuer := fs.String("issuer", "", "issuer URL of the organisation's identity provider (authorization code flow with PKCE, or --device)")
	device := fs.Bool("device", false, "with --issuer: use the device flow (confirm a code in a browser on any device)")
	clientID := fs.String("client-id", "", "OIDC client id (default with --user: "+DevClientID+")")
	scope := fs.String("scope", "openid profile", "scopes to request with --issuer")
	port := fs.Int("redirect-port", 0, "loopback port for the redirect with --issuer (default: any free port)")
	timeout := fs.Duration("timeout", 5*time.Minute, "how long to wait for the sign-in in the browser")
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
	// Start from what was remembered, so that signing in again needs no
	// flags but the method.
	p, _ := loadProfile(home)
	if *control != "" {
		if p.Control, err = checkControlURL(*control); err != nil {
			return err
		}
	}
	if p.Control == "" {
		return usagef("--control is required the first time")
	}
	if *trustFile != "" && *caFile != "" {
		return usagef("--trust and --ca exclude each other")
	}
	if *trustFile != "" {
		t, err := keys.LoadTrust(*trustFile)
		if err != nil {
			return err
		}
		p.TrustDomain, p.CA = t.TrustDomain, t.CA
		if t.CA == "" {
			e.errf("note: %s does not embed the CA; `stit connect` will need `stit login --ca`\n", *trustFile)
		}
	}
	if *caFile != "" {
		raw, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		if p.TrustDomain, err = trustDomainOf(raw); err != nil {
			return err
		}
		p.CA = string(raw)
	}
	methods := 0
	for _, set := range []bool{*user != "", *token != "", *issuer != ""} {
		if set {
			methods++
		}
	}
	if methods != 1 {
		return usagef("choose one of --user (development), --token and --issuer")
	}
	if *device && *issuer == "" {
		return usagef("--device goes with --issuer and --client-id")
	}
	hc, err := httpClient(p.CA)
	if err != nil {
		return err
	}
	var tok string
	switch {
	case *token == "-":
		raw, err := io.ReadAll(io.LimitReader(e.Stdin, 64<<10))
		if err != nil {
			return err
		}
		tok = strings.TrimSpace(string(raw))
	case *token != "":
		tok = *token
	case *user != "":
		id := *clientID
		if id == "" {
			id = DevClientID
		}
		if tok, err = devSignIn(hc, p.Control+DevIdPPath, id, *user); err != nil {
			return err
		}
	default:
		if *clientID == "" {
			return usagef("--issuer needs --client-id")
		}
		if !strings.HasPrefix(*issuer, "https://") {
			return usagef("--issuer must be an https URL")
		}
		if *device {
			tok, err = deviceSignIn(e, hc, *issuer, *clientID, *scope, *timeout, time.Sleep)
		} else {
			tok, err = browserSignIn(e, hc, *issuer, *clientID, *scope, *port, *timeout)
		}
		if err != nil {
			return err
		}
	}
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return errors.New("the token is empty or malformed")
	}
	// The token is only kept if the control plane accepts it.
	s := &session{e: e, home: home, env: u.env, json: u.json, profile: p, token: tok, http: hc}
	var me map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/me", nil, false, &me)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	pj, _ := json.MarshalIndent(p, "", "  ")
	if err := writeSecret(s.path("profile.json"), append(pj, '\n')); err != nil {
		return err
	}
	if err := writeSecret(s.path("token"), []byte(tok+"\n")); err != nil {
		return err
	}
	if u.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("signed in as %s of %s at %s\n", str(me, "subject"), str(me, "tenant"), p.Control)
	printMe(e, me)
	return nil
}

func printMe(e *Env, me map[string]any) {
	if r := strs(me, "stitRoles"); len(r) > 0 {
		e.outf("  administrative roles: %s\n", strings.Join(r, ", "))
	}
	if g := strs(me, "groups"); len(g) > 0 {
		e.outf("  groups: %s\n", strings.Join(g, ", "))
	}
	if r := strs(me, "roles"); len(r) > 0 {
		e.outf("  roles: %s\n", strings.Join(r, ", "))
	}
	if strong, _ := me["strongAuth"].(bool); !strong {
		e.outf("  note: this sign-in is not phishing resistant; privileged changes and device registration will be refused\n")
	}
}

func whoami(e *Env, args []string) error {
	fs := e.flagSet("whoami", "whoami")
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
	var me map[string]any
	raw, _, err := s.call(http.MethodGet, "/v1/me", nil, false, &me)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	e.outf("%s of %s at %s (environment %s)\n", str(me, "subject"), str(me, "tenant"), s.profile.Control, s.env)
	printMe(e, me)
	return nil
}
