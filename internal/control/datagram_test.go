package control

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/identity"
)

// The inventory of a host speaks about the protocol a service has: a TCP
// listener on the port of a udp service is another program.
func TestTheInventoryOfAUDPService(t *testing.T) {
	src := strings.Replace(string(examples.Workshop("target")), "protocol: ssh", "protocol: udp", 1)
	h := NewHarness(nil, start)
	c := h.NewInstance(connector(1))
	c.Sync()
	if n, r := h.Release([]byte(src), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	agent := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-admin"))
	agent.Sync()
	agent.Sync()
	listens := func(proto string) string {
		agent.Inventory = json.RawMessage(`{"collectedAt":1,"host":{"hostname":"admin","kernel":"6.8.0","os":"Ubuntu 24.04"},"capabilities":{"landlockAbi":4},
		 "listeners":[{"proto":"` + proto + `","family":"ipv4","address":"0.0.0.0","port":22,"scope":"any","pid":1,"process":"named","uid":70}],
		 "interfaces":[{"name":"eth0","addresses":["10.0.4.20/24"]}]}`)
		agent.Sync()
		return string(h.Do("ana", "GET", "/v1/findings", nil).Raw)
	}
	if got := listens("tcp"); strings.Contains(got, "direct-listener") {
		t.Errorf("a TCP listener counts for a udp service: %s", got)
	}
	if got := listens("udp"); !strings.Contains(got, "direct-listener") {
		t.Errorf("a UDP listener on every interface is not found: %s", got)
	}
	// The client learns what it has to carry.
	h.RegisterDevice("oto")
	r := h.Do("oto", "POST", "/v1/sessions", map[string]any{"service": "admin-ssh", "purpose": "maintenance"}, h.WithProof("oto"))
	if r.Status != 201 || r.Body["protocol"] != "udp" {
		t.Errorf("session: %d %s", r.Status, r.Raw)
	}
}
