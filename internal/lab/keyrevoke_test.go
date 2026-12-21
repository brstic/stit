package lab

import (
	"testing"
	"time"
)

// Revoking a grant key cuts the running flows of everything it signed, at the
// real connector, and the grants open nothing any more.
func TestRevokingAGrantKeyCutsItsFlows(t *testing.T) {
	l, _ := startWith(t, Options{}, 1)
	s, err := l.Open("mila", "orders-db", "maintenance")
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Dial(0, "orders-db", s)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echo(c, "before"); err != nil {
		t.Fatal(err)
	}
	r := l.H.Do("oto", "POST", "/v1/keys/"+l.H.Server.Keys.Grant.ID+"/revoke", map[string]any{"reason": "suspected leak", "inUse": true})
	if r.Status != 202 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	took, ok := ended(c, 10*time.Second)
	if !ok {
		t.Fatalf("the flow was still open after %v", took)
	}
	t.Logf("the flow ended %v after the key was revoked", took.Round(time.Millisecond))
	if _, err := l.Dial(0, "orders-db", s); err == nil {
		t.Fatal("a grant of the revoked key opened a flow")
	} else if status, reason := refusal(err); reason != "grant_revoked" {
		t.Fatalf("%d %q %v", status, reason, err)
	}
}
