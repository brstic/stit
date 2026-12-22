package gateway

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SecurityTxt is the content of /.well-known/security.txt (RFC 9116).
type SecurityTxt struct {
	Contact    []string
	Expires    time.Time
	Policy     string
	Encryption string
	Languages  []string
}

const securityTxtPath = "/.well-known/security.txt"

func (t *SecurityTxt) text(canonical string) string {
	var b strings.Builder
	line := func(field, v string) {
		if v != "" {
			b.WriteString(field + ": " + v + "\n")
		}
	}
	for _, c := range t.Contact {
		line("Contact", c)
	}
	line("Expires", t.Expires.UTC().Format(time.RFC3339))
	line("Encryption", t.Encryption)
	line("Policy", t.Policy)
	line("Preferred-Languages", strings.Join(t.Languages, ", "))
	line("Canonical", canonical)
	return b.String()
}

// serveSecurityTxt answers for the hosts of the policy, whatever their routes
// say. Once expired it is not found: nobody vouches for the addresses.
func (g *Gateway) serveSecurityTxt(x *exchange) bool {
	t := g.SecurityTxt
	if t == nil || g.DecideOnly || x.path != securityTxtPath || x.r.Method != http.MethodGet && x.r.Method != http.MethodHead {
		return false
	}
	known := false
	for _, p := range x.act.Set.Routes {
		known = known || slices.Contains(p.Spec.Hosts, x.host)
	}
	if !known {
		return false // refused like every other request for that host
	}
	if !g.now().Before(t.Expires) {
		x.refuse(http.StatusNotFound, "security_txt_expired", "not found")
		return true
	}
	g.count("security_txt")
	canonical := ""
	if g.Scheme == "https" {
		canonical = "https://" + x.host + securityTxtPath
	}
	body := t.text(canonical)
	h := x.w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "max-age=3600")
	h.Set("X-Content-Type-Options", "nosniff")
	if x.r.ContentLength != 0 {
		h.Set("Connection", "close")
	}
	x.w.WriteHeader(http.StatusOK)
	if x.r.Method != http.MethodHead {
		x.w.Write([]byte(body))
	}
	return true
}
