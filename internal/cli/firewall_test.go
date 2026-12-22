package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
)

func TestTheSiteFirewallFollowsThePolicy(t *testing.T) {
	code, out, notes := run(t, nil, "policy", "firewall", "--tenant", "workshop", "--site", "belgrade-dc",
		"--connector", "10.0.8.10", "--connector", "fd00:8::10", "--out", "192.0.2.10:7444", "--out", "[2001:db8::10]:7444", "--host", "shop-web=10.0.9.50", "../../examples/workshop/target")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, notes)
	}
	for _, want := range []string{
		`ip saddr { 10.0.8.10 } ip daddr 10.0.4.12 tcp dport 5432 accept`,
		`ip saddr { 10.0.9.50 } ip daddr 10.0.5.10 tcp dport 8443 accept`,
		`ip6 saddr { fd00:8::10 } ip6 daddr 2001:db8::10 tcp dport 7444 accept`,
		`ip6 daddr fd00:8::10 jump refuse`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no rule %q in:\n%s", want, out)
		}
	}
	// The shop's policy does not name the database.
	if strings.Contains(out, "{ 10.0.9.50 } ip daddr 10.0.4.12") {
		t.Error("the shop is let in to the database")
	}
	for _, s := range []string{"10.0.4.12 tcp dport 5432", "10.0.4.20 tcp dport 22"} {
		if strings.Index(out, s+" accept") > strings.Index(out, s+" jump refuse") {
			t.Errorf("%s is refused before the connectors are let in", s)
		}
	}
	if !strings.Contains(notes, "orders-api may connect to orders-broker") {
		t.Errorf("a workload without a host is not mentioned: %q", notes)
	}
	file := filepath.Join(t.TempDir(), "udp.yaml")
	if err := os.WriteFile(file, []byte(strings.Replace(string(examples.Workshop("target")), "protocol: ssh", "protocol: udp", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, _ = run(t, nil, "policy", "firewall", "--tenant", "workshop", "--site", "belgrade-dc", "--connector", "10.0.8.10", "--out", "192.0.2.10:7444", file)
	for _, want := range []string{`daddr 10.0.4.20 udp dport 22 accept`, `daddr 10.0.4.20 udp dport 22 jump refuse`, `daddr 192.0.2.10 tcp dport 7444 accept`} {
		if !strings.Contains(out, want) {
			t.Errorf("no rule %q in:\n%s", want, out)
		}
	}
	code, _, notes = run(t, nil, "policy", "firewall", "--tenant", "workshop", "--site", "nowhere", "--connector", "10.0.8.10", "--out", "192.0.2.10:7444", "../../examples/workshop/target")
	if code != 2 || !strings.Contains(notes, "no private service") {
		t.Errorf("an unknown site: %d %q", code, notes)
	}
}
