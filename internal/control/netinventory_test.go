package control

import (
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
)

func TestOpeningsAroundTheConnectorAreFindings(t *testing.T) {
	h, c := released(t)
	report := func(site string, openings ...any) map[string]any {
		return map[string]any{"site": site, "source": "aws-main", "openings": append([]any{}, openings...)}
	}
	open := map[string]any{"kind": "security-group", "name": "sg-1", "addresses": []string{"10.0.4.12", "198.51.100.7"}, "protocol": "tcp", "fromPort": 5432, "toPort": 5432, "sources": []string{"0.0.0.0/0"}, "internet": true}
	put := func(who string, body any) Result { return h.Do(who, "PUT", "/v1/network-inventory", body) }
	want(t, put("ana", report("belgrade-dc", open)), 403, "forbidden")
	want(t, put("oto", report("belgrade", open)), 400, "unknown_site")
	want(t, put("oto", report("belgrade-dc", map[string]any{"kind": "tunnel", "name": "x"})), 400, "report_invalid")
	want(t, put("oto", report("belgrade-dc", open)), 200, "")

	finding := func() string {
		r := h.Do("ana", "GET", "/v1/findings", nil)
		want(t, r, 200, "")
		if !strings.Contains(string(r.Raw), "network-opening") {
			return ""
		}
		return string(r.Raw)
	}
	if f := finding(); !strings.Contains(f, "sg-1 lets the internet (0.0.0.0/0) in to 10.0.4.12:5432") || !strings.Contains(f, `"high"`) {
		t.Errorf("findings: %s", f)
	}
	r := h.Do("ana", "GET", "/v1/network-inventory", nil)
	want(t, r, 200, "")
	if !strings.Contains(string(r.Raw), `"by":"oto"`) || !strings.Contains(string(r.Raw), `"service":"orders-db"`) {
		t.Errorf("reports: %s", r.Raw)
	}
	want(t, h.Do("mila", "GET", "/v1/network-inventory", nil), 403, "forbidden")

	// The policy decides what is an opening: once the service moves, the
	// same report no longer concerns it.
	moved := strings.ReplaceAll(string(examples.Workshop("target")), "10.0.4.12", "10.0.4.13")
	if n, r := h.Release([]byte(moved), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if f := finding(); f != "" {
		t.Errorf("after the service moved: %s", f)
	}
	if n, r := h.Release(examples.Workshop("target"), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if finding() == "" {
		t.Error("the report was forgotten")
	}
	// Closed and reported again.
	want(t, put("oto", report("belgrade-dc")), 200, "")
	if f := finding(); f != "" {
		t.Errorf("after it was closed: %s", f)
	}
}
