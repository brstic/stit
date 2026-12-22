package authn

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/internal/devidp"
)

func idp(t *testing.T) (*devidp.Provider, *httptest.Server) {
	t.Helper()
	var p *devidp.Provider
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.Handler().ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	var err error
	p, err = devidp.New(srv.URL, []devidp.User{
		{Subject: "mila", Name: "Mila", Tenant: "workshop", Groups: []string{"dba"}, StitRoles: []string{RoleOperator}, AMR: []string{"hwk"}, Risk: "low"},
		{Subject: "c-77", Name: "Kupac", Tenant: "workshop", Roles: []string{"customer"}, AMR: []string{"pwd"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p, srv
}

func TestOIDCVerification(t *testing.T) {
	p, srv := idp(t)
	ctx := context.Background()
	v, err := NewOIDC(ctx, srv.URL, "stit-console", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, _ := p.Token("mila", "stit-console", "", time.Time{})
	pr, err := v.Verify(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Tenant != "workshop" || pr.Subject != "mila" || !pr.HasRole(RoleOperator) || pr.HasRole(RoleAuditor) || !pr.StrongAuth() || pr.Risk != "low" {
		t.Fatalf("principal: %+v", pr)
	}
	if !pr.Fresh(time.Now(), time.Minute) || pr.Fresh(time.Now().Add(time.Hour), time.Minute) {
		t.Fatal("freshness")
	}
	id := pr.Identity("production")
	if !id.Verified || !id.Has("group:dba") {
		t.Fatalf("identity: %+v", id)
	}
	cust, _ := p.Token("c-77", "stit-console", "", time.Time{})
	if c, _ := v.Verify(ctx, cust); c == nil || c.StrongAuth() || c.Risk != "" {
		t.Fatalf("customer: %+v", c)
	}

	// Wrong audience, tampering, another issuer, expiry, no token.
	other, _ := p.Token("mila", "some-other-app", "", time.Time{})
	if _, err := v.Verify(ctx, other); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("wrong audience: %v", err)
	}
	parts := strings.Split(tok, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"mila"`, `"root"`, 1))) + "." + parts[2]
	if _, err := v.Verify(ctx, forged); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("tampered: %v", err)
	}
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + "."
	if _, err := v.Verify(ctx, none); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("alg none: %v", err)
	}
	rogue, rogueSrv := idp(t)
	_ = rogueSrv
	rogueTok, _ := rogue.Token("mila", "stit-console", "", time.Time{})
	if _, err := v.Verify(ctx, rogueTok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("token of another issuer: %v", err)
	}
	late, _ := NewOIDC(ctx, srv.URL, "stit-console", nil, func() time.Time { return time.Now().Add(time.Hour) })
	if _, err := late.Verify(ctx, tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := v.Verify(ctx, ""); !errors.Is(err, ErrNoToken) {
		t.Fatalf("empty: %v", err)
	}
}

// The full Authorization Code + PKCE flow against the lab provider.
func TestAuthorizationCodeWithPKCE(t *testing.T) {
	_, srv := idp(t)
	verifier := "a-very-long-random-code-verifier-0123456789-abcdefghij"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	authz := func(q url.Values) *http.Response {
		resp, err := client.Get(srv.URL + "/authorize?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	q := url.Values{"response_type": {"code"}, "client_id": {"stit-cli"}, "redirect_uri": {"http://127.0.0.1:53999/callback"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"xyz"}, "nonce": {"n-1"}, "login_hint": {"mila"}}
	resp := authz(q)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("redirect: %s", loc)
	}
	exchange := func(code, verifier string) (int, map[string]any) {
		resp, err := http.PostForm(srv.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
			"client_id": {"stit-cli"}, "redirect_uri": {"http://127.0.0.1:53999/callback"}})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		b, _ := io.ReadAll(resp.Body)
		json.Unmarshal(b, &body)
		return resp.StatusCode, body
	}
	// A stolen code without the verifier is useless, and burns the code.
	if status, _ := exchange(code, "wrong-verifier-wrong-verifier-wrong-verifier-123"); status != 400 {
		t.Fatalf("wrong verifier: %d", status)
	}
	if status, _ := exchange(code, verifier); status != 400 {
		t.Fatal("code reusable after a failed exchange")
	}
	resp = authz(q)
	loc, _ = url.Parse(resp.Header.Get("Location"))
	status, body := exchange(loc.Query().Get("code"), verifier)
	if status != 200 || body["id_token"] == nil {
		t.Fatalf("exchange: %d %v", status, body)
	}
	v, _ := NewOIDC(context.Background(), srv.URL, "stit-cli", nil, nil)
	if pr, err := v.Verify(context.Background(), body["id_token"].(string)); err != nil || pr.Subject != "mila" {
		t.Fatalf("token from flow: %v", err)
	}
	if status, _ := exchange(loc.Query().Get("code"), verifier); status != 400 {
		t.Fatal("code is not single use")
	}
	// No PKCE, plain PKCE and non-loopback redirects are refused.
	for name, mut := range map[string]func(url.Values){
		"no pkce":         func(v url.Values) { v.Del("code_challenge") },
		"plain pkce":      func(v url.Values) { v.Set("code_challenge_method", "plain") },
		"remote redirect": func(v url.Values) { v.Set("redirect_uri", "https://attacker.example/cb") },
	} {
		bad := url.Values{}
		for k, vs := range q {
			bad[k] = vs
		}
		mut(bad)
		if r := authz(bad); r.StatusCode != 400 {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
}

func TestBearer(t *testing.T) {
	r := httptest.NewRequest("GET", "/v1/services?access_token=in-query", nil)
	if Bearer(r) != "" {
		t.Fatal("token taken from the query string")
	}
	r.Header.Set("Authorization", "Bearer abc.def.ghi")
	if Bearer(r) != "abc.def.ghi" {
		t.Fatal("bearer not parsed")
	}
	r.Header.Set("Authorization", "Basic abc")
	if Bearer(r) != "" {
		t.Fatal("basic accepted")
	}
}

func TestIdentityProviderUnavailable(t *testing.T) {
	ctx := context.Background()
	p, srv := idp(t)
	e := &Eventual{}
	tok, _ := p.Token("mila", "stit-console", "", time.Time{})
	if _, err := e.Verify(ctx, tok); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("before the provider was ever reached: %v", err)
	}
	if _, err := e.Verify(ctx, ""); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no token: %v", err)
	}
	known, err := NewOIDC(ctx, srv.URL, "stit-console", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := NewOIDC(ctx, srv.URL, "stit-console", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Set(known)
	if _, err := e.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	// The key is known: who signed in before goes on working.
	if pr, err := e.Verify(ctx, tok); err != nil || pr.Subject != "mila" {
		t.Fatalf("a token of a known key: %v", err)
	}
	// The key was never fetched: not a verdict on the token.
	if _, err := fresh.Verify(ctx, tok); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("keys out of reach: %v", err)
	}
	if _, err := e.Verify(ctx, "not-a-token"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("garbage: %v", err)
	}
}
