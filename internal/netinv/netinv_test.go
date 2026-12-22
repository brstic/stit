package netinv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/policy"
)

const site = "belgrade-dc"

func files(t *testing.T, names ...string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join("testdata", n+".json"))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

func judge(t *testing.T, r *Report) map[string][]Concern {
	t.Helper()
	draft, err := policy.Parse(examples.Workshop("target"))
	if err != nil {
		t.Fatal(err)
	}
	set, issues := policy.Compile("workshop", "production", draft)
	if set == nil {
		t.Fatal(issues)
	}
	out := map[string][]Concern{}
	for _, c := range Judge(set, r) {
		out[c.Service] = append(out[c.Service], c)
	}
	return out
}

func TestAWSExports(t *testing.T) {
	r, err := Parse(site, "aws", files(t, "security-groups", "network-interfaces", "load-balancers", "vpn-connections"), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := judge(t, r)
	for service, want := range map[string]struct{ severity, detail string }{
		"orders-db":     {"medium", "security group sg-db (db) at eni-db lets 10.0.0.0/8 in to 10.0.4.12:5432, which includes the other end of VPN vpn-branch"},
		"admin-ssh":     {"high", "security group sg-admin (admin) at eni-admin lets the internet (0.0.0.0/0, ::/0) in to 10.0.4.20:22"},
		"orders-broker": {"high", "load balancer shop (through sg-broker at eni-broker) lets the internet in to 10.0.5.10:8443"},
	} {
		if c := got[service]; len(c) != 1 || c[0].Severity != want.severity || c[0].Detail != want.detail {
			t.Errorf("%s: %+v", service, c)
		}
		delete(got, service)
	}
	// One address and a named group let the connector in; UDP is not TCP.
	if len(got) != 0 {
		t.Errorf("not expected: %+v", got)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"load balancer raw faces", "sg-lost is attached", "prefix list pl-1"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note about %q in:\n%s", want, notes)
		}
	}
}

// The exports hold keys and passwords; the report must not.
func TestSecretsOfAnExportStayBehind(t *testing.T) {
	r, err := Parse(site, "all", files(t, "security-groups", "network-interfaces", "vpn-connections", "docker"), []string{"10.0.4.12"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "THE-SECRET") {
		t.Fatalf("a secret is in the report: %s", raw)
	}
}

func TestPublishedPorts(t *testing.T) {
	r, err := Parse(site, "db-1", files(t, "docker"), []string{"10.0.4.12", "10.0.4.20"})
	if err != nil {
		t.Fatal(err)
	}
	got := judge(t, r)
	if c := got["orders-db"]; len(c) != 2 || c[0].Severity != "medium" || !strings.Contains(c[0].Detail, "5432/tcp of container postgres") {
		t.Errorf("a published database: %+v", c)
	}
	if len(got["admin-ssh"]) != 0 {
		t.Errorf("a port published on loopback only: %+v", got["admin-ssh"])
	}
	// The same host with a public address.
	if r, err = Parse(site, "db-1", files(t, "docker"), []string{"10.0.4.12", "93.184.216.34"}); err != nil {
		t.Fatal(err)
	}
	if c := judge(t, r)["orders-db"]; len(c) == 0 || c[0].Severity != "high" {
		t.Errorf("published on a public address: %+v", c)
	}
}

func TestAnExportThatDoesNotSayEnoughIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		files [][]byte
		want  string
	}{
		"groups alone":             {files(t, "security-groups"), "only useful together"},
		"balancers alone":          {files(t, "load-balancers"), "export them"},
		"one page of several":      {[][]byte{[]byte(`{"SecurityGroups":[],"NextToken":"x"}`)}, "only a part"},
		"something else":           {[][]byte{[]byte(`{"Reservations":[]}`)}, "none of the exports"},
		"not JSON":                 {[][]byte{[]byte("sg-1 tcp 22")}, "not JSON"},
		"a list of something else": {[][]byte{[]byte(`[{"Id":"1"}]`)}, "docker inspect"},
		"a host without addresses": {files(t, "docker"), "--address"},
		"ports in reverse":         {[][]byte{[]byte(`{"openings":[{"kind":"security-group","name":"x","protocol":"tcp","fromPort":9,"toPort":1}]}`)}, "not a range"},
	} {
		if _, err := Parse(site, "x", c.files, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPublic(t *testing.T) {
	for cidr, want := range map[string]bool{"0.0.0.0/0": true, "::/0": true, "10.0.0.0/8": false, "10.0.0.0/7": true, "172.16.0.0/12": false, "172.0.0.0/8": true,
		"203.0.0.0/8": true, "198.51.100.7/32": false, "8.8.8.0/24": true, "fd00::/8": false, "2a00::/16": true, "sg-1": false} {
		if got, _ := public(cidr); got != want {
			t.Errorf("%s: %v", cidr, got)
		}
	}
}
