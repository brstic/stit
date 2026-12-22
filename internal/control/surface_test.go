package control

import (
	"crypto/ed25519"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/approval"
)

const pageOrigin = "https://approve.console.stit.test"

var pageRP = virtualwebauthn.RelyingParty{ID: consoleRP.ID, Name: "STIT", Origin: pageOrigin}

type surfaceTest struct {
	*testing.T
	h    *Harness
	page http.Handler
	lena keyring
	key  key
}

func newSurface(t *testing.T) *surfaceTest {
	h := withKeys(t, 0)
	h.Server.Config.ApprovalOrigin = pageOrigin
	c := h.NewInstance(connector(1))
	c.Sync()
	if n, r := h.Release(examples.Workshop("target"), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	s := &surfaceTest{t, h, h.Server.SurfaceHandler(), keyring{t, h, "token-lena"}, newKey(false)}
	want(t, s.ask("i-0", nil), 409, "passkey_none")
	want(t, s.lena.register(s.key), 201, "")
	return s
}

func (s *surfaceTest) ask(intent string, change map[string]any) Result {
	body := map[string]any{"workload": "orders-api", "resource": map[string]string{"type": "order", "id": "o-1001"}, "amount": 800000, "intent": intent, "requester": "sava",
		"params": map[string]any{"reason": "damaged"}}
	for k, v := range change {
		body[k] = v
		if v == nil {
			delete(body, k)
		}
	}
	return s.h.Do("lena", "POST", "/v1/operations/order.refund/approvals", body, s.h.WithProof("lena"))
}

// pending makes a request and returns its path on the page.
func (s *surfaceTest) pending(intent string) (id, path string) {
	s.Helper()
	r := s.ask(intent, nil)
	want(s.T, r, 202, "")
	if r.Body["approval"] != nil {
		s.Fatal("approved without the page")
	}
	id = r.Body["request"].(string)
	return id, strings.TrimPrefix(r.Body["url"].(string), pageOrigin)
}

func (s *surfaceTest) get(path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.page.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

func (s *surfaceTest) post(path, body string, opts ...Opt) Result {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Origin", pageOrigin)
	r.Header.Set("Content-Type", "application/json")
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	s.page.ServeHTTP(w, r)
	out := Result{Status: w.Code, Raw: w.Body.Bytes()}
	json.Unmarshal(out.Raw, &out.Body)
	return out
}

var optionsRe = regexp.MustCompile(`data-options="([^"]*)"`)

// sign lets the key answer what the page asks, on the given origin.
func (s *surfaceTest) sign(path string, rp virtualwebauthn.RelyingParty) string {
	s.Helper()
	m := optionsRe.FindStringSubmatch(s.get(path).Body.String())
	if m == nil {
		s.Fatalf("no request on the page: %s", s.get(path).Body)
	}
	o, err := virtualwebauthn.ParseAssertionOptions(html.UnescapeString(m[1]))
	if err != nil {
		s.Fatal(err)
	}
	return virtualwebauthn.CreateAssertionResponse(rp, s.key.auth, s.key.cred, *o)
}

func (s *surfaceTest) state(id string) Result {
	return s.lena.do("GET", "/v1/operation-approvals/"+id, nil)
}

func TestOperationsAreApprovedOnThePageOnly(t *testing.T) {
	s := newSurface(t)
	id, path := s.pending("i-1")
	w := s.get(path)
	for _, shown := range []string{"8000.00", "o-1001", "sava", "i-1", "damaged", "orders-api", "order.refund"} {
		if !strings.Contains(w.Body.String(), shown) {
			t.Errorf("the page does not show %q", shown)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("policy of the page: %q", csp)
	}
	want(t, s.state(id), 200, "")
	want(t, s.h.Do("oto", "GET", "/v1/operation-approvals/"+id, nil), 404, "not_found")

	// The console cannot take the signature in the page's place, nor can a
	// signature for one operation serve another.
	want(t, s.post(path+"/approve", s.sign(path, consoleRP)), 403, "passkey_invalid")
	_, other := s.pending("i-2")
	want(t, s.post(other+"/approve", s.sign(path, pageRP)), 403, "passkey_invalid")
	want(t, s.post(path+"/approve", s.sign(path, pageRP), Header("Origin", consoleRP.Origin)), 403, "wrong_origin")
	if st := s.state(id).Body["state"]; st != "pending" {
		t.Fatalf("state %v", st)
	}

	signed := s.sign(path, pageRP)
	want(t, s.post(path+"/approve", signed), 200, "")
	r := s.state(id)
	token, _ := r.Body["approval"].(string)
	grant := s.h.Server.Keys.Grant
	c, err := approval.Verify(token, map[string]ed25519.PublicKey{grant.ID: grant.Public()}, s.h.Server.Config.Issuer, s.h.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c.Amount != 800000 || c.Resource != "o-1001" || c.Requester != "sava" || c.Approver != "lena" || c.Intent != "i-1" || c.ParamsHash == "" {
		t.Errorf("approved: %+v", c)
	}
	want(t, s.post(path+"/approve", signed), 409, "already_decided")

	want(t, s.post(other+"/refuse", "{}"), 200, "")
	want(t, s.post(other+"/refuse", "{}"), 409, "already_decided")
	if !strings.Contains(s.get(other).Body.String(), "Refused") {
		t.Error("the page does not say that it was refused")
	}
	seen := map[string]int{}
	for _, e := range s.h.Do("ana", "GET", "/v1/audit?actionPrefix=operation.approve&limit=50", nil).Body["events"].([]any) {
		m := e.(map[string]any)
		reason, _ := m["reason"].(string)
		seen[m["outcome"].(string)+"/"+reason]++
	}
	if seen["ok/"] != 1 || seen["deny/passkey_invalid"] != 2 || seen["deny/refused_by_approver"] != 1 {
		t.Errorf("trail: %v", seen)
	}
}

func TestAnApprovalRequestDoesNotOutliveItsReasons(t *testing.T) {
	s := newSurface(t)
	hidden := s.ask("i-1", map[string]any{"params": nil, "paramsHash": "sha256:" + strings.Repeat("0", 64)})
	want(t, hidden, 400, "params_required")
	want(t, s.ask("i-1", map[string]any{"requester": "lena"}), 403, "self_approval")

	// Marks that turn the text around are written out.
	r := s.ask("i-1", map[string]any{"requester": "sava\u202eavas"})
	want(t, r, 202, "")
	if b := s.get(strings.TrimPrefix(r.Body["url"].(string), pageOrigin)).Body.String(); strings.Contains(b, "\u202e") || !strings.Contains(b, `\u{202E}`) {
		t.Error("the page hides a direction mark")
	}

	id, late := s.pending("i-2")
	signed := s.sign(late, pageRP)
	s.h.Advance(11 * time.Minute)
	want(t, s.post(late+"/approve", signed), 409, "already_decided")
	if st := s.state(id).Body["state"]; st != "expired" {
		t.Errorf("state %v", st)
	}

	// The approver's standing counts when they sign, not when they asked.
	_, path := s.pending("i-3")
	signed = s.sign(path, pageRP)
	want(t, s.h.Do("oto", "POST", "/v1/subjects/lena/revoke", map[string]string{"reason": "left"}), 202, "")
	if r := s.post(path+"/approve", signed); r.Status == 200 {
		t.Error("a revoked person approved")
	}
	if w := s.get("/a/rival/" + strings.Split(path, "/")[3]); w.Code != 404 {
		t.Errorf("another organisation's address: %d", w.Code)
	}
}
