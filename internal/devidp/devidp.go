// Package devidp is a small OpenID Connect provider for the lab and for
// tests. It implements exactly what STIT needs from a real identity provider
// - discovery, JWKS, Authorization Code with PKCE (S256), RS256 ID tokens -
// so the same verification code runs against it and against Keycloak, Entra
// or Okta.
//
// It is not an identity provider for production: users are a static list and
// "logging in" is picking one of them. It refuses redirect URIs that are not
// loopback addresses.
package devidp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// User is a test identity.
type User struct {
	Subject   string   `json:"sub"`
	Name      string   `json:"name"`
	Tenant    string   `json:"tenant"`
	Groups    []string `json:"groups,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	StitRoles []string `json:"stitRoles,omitempty"`
	// AMR lists authentication methods; "hwk" stands for a passkey.
	AMR  []string `json:"amr,omitempty"`
	Risk string   `json:"risk,omitempty"`
}

// Provider is the running IdP.
type Provider struct {
	Issuer string
	Clock  func() time.Time
	// TokenTTL is the ID token lifetime.
	TokenTTL time.Duration

	key   *rsa.PrivateKey
	kid   string
	users map[string]User

	mu    sync.Mutex
	codes map[string]authCode
}

type authCode struct {
	user      User
	clientID  string
	redirect  string
	challenge string
	nonce     string
	expires   time.Time
}

// New creates a provider. issuer must be the externally visible base URL.
func New(issuer string, users []User) (*Provider, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	p := &Provider{Issuer: strings.TrimSuffix(issuer, "/"), TokenTTL: 10 * time.Minute, key: key, kid: "devidp-1", users: map[string]User{}, codes: map[string]authCode{}}
	for _, u := range users {
		p.users[u.Subject] = u
	}
	return p, nil
}

func (p *Provider) now() time.Time {
	if p.Clock != nil {
		return p.Clock()
	}
	return time.Now()
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomID() string {
	var b [24]byte
	rand.Read(b[:])
	return b64(b[:])
}

// Token mints an ID token for a known user. Tests use it directly; the HTTP
// flow ends in the same call.
func (p *Provider) Token(subject, audience, nonce string, authTime time.Time) (string, error) {
	u, ok := p.users[subject]
	if !ok {
		return "", fmt.Errorf("devidp: unknown user %q", subject)
	}
	now := p.now()
	if authTime.IsZero() {
		authTime = now
	}
	claims := map[string]any{
		"iss": p.Issuer, "aud": audience, "sub": u.Subject, "name": u.Name,
		"iat": now.Unix(), "exp": now.Add(p.TokenTTL).Unix(), "auth_time": authTime.Unix(),
		"stit_tenant": u.Tenant,
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if len(u.Groups) > 0 {
		claims["groups"] = u.Groups
	}
	if len(u.Roles) > 0 {
		claims["roles"] = u.Roles
	}
	if len(u.StitRoles) > 0 {
		claims["stit_roles"] = u.StitRoles
	}
	if len(u.AMR) > 0 {
		claims["amr"] = u.AMR
	}
	if u.Risk != "" {
		claims["stit_risk"] = u.Risk
	}
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": p.kid})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64(sig), nil
}

// Handler serves the OIDC endpoints.
func (p *Provider) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/authorize", "token_endpoint": p.Issuer + "/token",
		"jwks_uri": p.Issuer + "/jwks", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported": []string{"S256"}, "grant_types_supported": []string{"authorization_code"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := p.key.PublicKey
	writeJSON(w, 200, map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.kid,
		"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func loopback(redirect string) bool {
	u, err := url.Parse(redirect)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>STIT lab sign-in</title>
<style>body{font:15px system-ui;margin:3rem auto;max-width:28rem;color:#16202b}
.note{background:#fff4d6;border:1px solid #e2c46a;padding:.6rem .8rem;border-radius:6px}
a.user{display:block;margin:.5rem 0;padding:.7rem .9rem;border:1px solid #c9d3dd;border-radius:8px;text-decoration:none;color:inherit}
a.user:hover{border-color:#1f6feb}small{color:#5a6b7b}</style></head><body>
<h1>Lab sign-in</h1>
<p class="note">Development identity provider. Pick a test user; there are no passwords here and this must never face a network.</p>
{{range .Users}}<a class="user" href="{{.Link}}"><strong>{{.Name}}</strong><br><small>{{.Subject}} · {{.Tenant}} · {{.Detail}}</small></a>{{end}}
</body></html>`))

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	redirect := q.Get("redirect_uri")
	if !loopback(redirect) {
		http.Error(w, "redirect_uri must be a loopback address", http.StatusBadRequest)
		return
	}
	if q.Get("response_type") != "code" || q.Get("client_id") == "" {
		http.Error(w, "unsupported request", http.StatusBadRequest)
		return
	}
	// PKCE is mandatory and only S256 is accepted.
	if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) < 43 {
		http.Error(w, "PKCE with S256 is required", http.StatusBadRequest)
		return
	}
	pick := q.Get("login_hint")
	if pick == "" {
		type row struct{ Name, Subject, Tenant, Detail, Link string }
		var rows []row
		for _, u := range p.users {
			l := *r.URL
			lq := l.Query()
			lq.Set("login_hint", u.Subject)
			l.RawQuery = lq.Encode()
			rows = append(rows, row{u.Name, u.Subject, u.Tenant, strings.Join(append(append([]string{}, u.Groups...), u.StitRoles...), ", "), l.String()})
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		loginPage.Execute(w, map[string]any{"Users": rows})
		return
	}
	u, ok := p.users[pick]
	if !ok {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	code := randomID()
	p.mu.Lock()
	p.codes[code] = authCode{user: u, clientID: q.Get("client_id"), redirect: redirect, challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), expires: p.now().Add(time.Minute)}
	p.mu.Unlock()
	ru, _ := url.Parse(redirect)
	rq := ru.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	ru.RawQuery = rq.Encode()
	http.Redirect(w, r, ru.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid_request"})
		return
	}
	if r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, 400, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	code := r.PostForm.Get("code")
	p.mu.Lock()
	ac, ok := p.codes[code]
	delete(p.codes, code) // single use, whatever happens next
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || p.now().After(ac.expires) || ac.clientID != r.PostForm.Get("client_id") || ac.redirect != r.PostForm.Get("redirect_uri") ||
		subtle.ConstantTimeCompare([]byte(b64(sum[:])), []byte(ac.challenge)) != 1 {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		return
	}
	tok, err := p.Token(ac.user.Subject, ac.clientID, ac.nonce, p.now())
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error"})
		return
	}
	writeJSON(w, 200, map[string]any{"id_token": tok, "access_token": tok, "token_type": "Bearer", "expires_in": int(p.TokenTTL.Seconds())})
}
