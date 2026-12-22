package gateway

import (
	"strings"
	"testing"
	"time"
)

func TestSecurityTxt(t *testing.T) {
	l := newLab(t, nil)
	const path = "/.well-known/security.txt"
	if r := l.one(get(path)); r.Status == 200 {
		t.Fatalf("served without being configured: %q", r.Body)
	}
	l.gw.Scheme = "https"
	l.gw.SecurityTxt = &SecurityTxt{Contact: []string{"https://shop.example/security", "mailto:security@shop.example"}, Expires: l.clock().Add(48 * time.Hour), Languages: []string{"sr", "en"}}
	want := "Contact: https://shop.example/security\nContact: mailto:security@shop.example\nExpires: " + l.clock().Add(48*time.Hour).UTC().Format(time.RFC3339) +
		"\nPreferred-Languages: sr, en\nCanonical: https://" + host + path + "\n"
	r := l.one(get(path))
	if r.Status != 200 || r.Body != want || r.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("%d %v\n%s", r.Status, r.Header, r.Body)
	}
	// Another host learns nothing, and only reading is answered.
	if r := l.one(strings.Replace(get(path), "Host: "+host, "Host: other.example", 1)); r.Status == 200 {
		t.Error("served for a host the policy does not know")
	}
	if r := l.one(post(path, "{}", jsonType)); r.Status == 200 {
		t.Error("POST was answered")
	}
	// Whoever finds a weakness can also write while the policy is stale.
	l.fixed.Active.Engine.NotAfter = l.clock().Add(-time.Second)
	if r := l.one(get(path)); r.Status != 200 {
		t.Errorf("under an expired policy: %d", r.Status)
	}
	l.gw.SecurityTxt.Expires = l.clock()
	if r := l.one(get(path)); r.Status != 404 || r.Code != "security_txt_expired" {
		t.Errorf("expired: %d %s", r.Status, r.Code)
	}
	if l.app.count() != 0 {
		t.Error("the application was asked")
	}
}
