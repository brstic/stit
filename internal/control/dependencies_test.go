package control

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/identity"
)

func connections(host string, lines ...string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"collectedAt":1,"host":{"hostname":%q},"connections":[%s]}`, host, strings.Join(lines, ",")))
}

func to(address string, port, uid, count int) string {
	return fmt.Sprintf(`{"address":%q,"port":%d,"uid":%d,"count":%d}`, address, port, uid, count)
}

func dependenciesOf(t *testing.T, h *Harness) map[string]Dependency {
	t.Helper()
	r := h.Do("ana", "GET", "/v1/dependencies", nil)
	want(t, r, 200, "")
	var body struct{ Dependencies []Dependency }
	if err := json.Unmarshal(r.Raw, &body); err != nil {
		t.Fatal(err)
	}
	out := map[string]Dependency{}
	for _, d := range body.Dependencies {
		out[fmt.Sprintf("%s %s:%d", d.Workload, d.Address, d.Port)] = d
	}
	return out
}

func TestLearnedDependenciesNeedApproval(t *testing.T) {
	h, c := released(t)
	one := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-web-1"))
	two := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-web-2"))
	one.Sync()
	two.Sync()
	first := h.Now()
	one.Inventory = connections("web-1",
		to("10.0.5.10", 8443, 2001, 3),
		to("::ffff:10.0.5.10", 8443, 2001, 1),
		to("203.0.113.9", 443, 2001, 1),
		to("10.0.4.12", 5432, 2001, 2),
		to("10.0.4.20", 22, 2003, 1),
		to("10.9.9.9", 22, 0, 1), // no workload's account
		to("not an address", 1, 2001, 1), to("127.0.0.1", 80, 2001, 1), to("10.0.4.13", 70000, 2001, 1))
	one.Sync()
	h.Advance(time.Minute)
	two.Inventory = connections("web-2", to("10.0.4.12", 5432, 2001, 1))
	two.Sync()

	got := dependenciesOf(t, h)
	for k, state := range map[string]string{
		"shop-web 10.0.5.10:8443":    DependencyApproved,
		"shop-web 203.0.113.9:443":   DependencyUndetermined,
		"shop-web 10.0.4.12:5432":    DependencyUnapproved,
		"report-worker 10.0.4.20:22": DependencyUnapproved,
	} {
		if got[k].State != state {
			t.Errorf("%s: %q, want %q", k, got[k].State, state)
		}
	}
	if len(got) != 4 {
		t.Errorf("%d dependencies: %+v", len(got), got)
	}
	if n := got["shop-web 10.0.5.10:8443"].Sources[0].Connections; n != 4 {
		t.Errorf("one address in two notations: %d connections", n)
	}
	db := got["shop-web 10.0.4.12:5432"]
	if db.Service != "orders-db" || len(db.Sources) != 2 || db.Sources[0].Instance == db.Sources[1].Instance || !db.FirstSeen.Equal(first) || !db.LastSeen.Equal(h.Now()) {
		t.Errorf("provenance: %+v", db)
	}
	f := h.Do("ana", "GET", "/v1/findings", nil)
	if s := string(f.Raw); strings.Count(s, "unapproved-dependency") != 2 || !strings.Contains(s, "service orders-db") || strings.Contains(s, "203.0.113.9") {
		t.Errorf("findings: %s", s)
	}
	if r := h.Do("ana", "GET", "/v1/exposure/shop-public", nil); !strings.Contains(string(r.Raw), "seen in traffic but is not approved") {
		t.Errorf("the exposure of the shop does not mention it: %s", r.Raw)
	}
	want(t, h.Do("mila", "GET", "/v1/dependencies", nil), 403, "forbidden")

	// The owner approves one through the policy; nothing else settles it.
	rule := `    - {service: orders-broker, purpose: "one input object, one result"}`
	src := strings.Replace(string(examples.Workshop("target")), rule, rule+"\n    - {service: admin-ssh}", 1)
	if n, r := h.Release([]byte(src), c, one, two); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if got := dependenciesOf(t, h); got["report-worker 10.0.4.20:22"].State != DependencyApproved || got["shop-web 10.0.4.12:5432"].State != DependencyUnapproved {
		t.Errorf("after the release: %+v", got)
	}

	// What is no longer seen is forgotten; what is still seen keeps its start.
	one.Inventory, two.Inventory = nil, nil
	h.Advance(dependencyTTL - time.Hour)
	two.Inventory = connections("web-2", to("10.0.4.12", 5432, 2001, 1))
	two.Sync()
	h.Advance(2 * time.Hour)
	got = dependenciesOf(t, h)
	if db = got["shop-web 10.0.4.12:5432"]; len(got) != 1 || len(db.Sources) != 1 || !db.FirstSeen.Equal(first.Add(time.Minute)) {
		t.Errorf("after a week: %+v", got)
	}
}

func TestAScanDoesNotFillTheStore(t *testing.T) {
	h, _ := released(t)
	agent := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-web-1"))
	agent.Sync()
	var lines []string
	for i := 0; i < maxObserved+50; i++ {
		lines = append(lines, to(fmt.Sprintf("10.7.%d.%d", i/200, i%200+1), 445, 2001, 1))
	}
	agent.Inventory = connections("web-1", lines...)
	agent.Sync()
	agent.Sync()
	if n := len(dependenciesOf(t, h)); n != maxObserved {
		t.Errorf("%d destinations kept", n)
	}
	if f := h.Do("ana", "GET", "/v1/findings", nil); !strings.Contains(string(f.Raw), "further ones are not recorded") {
		t.Error("the limit is reached in silence")
	}
}

// What stit-watcher adds: UDP, and programs outside the sandbox profile.
func TestDatagramsAndUnexpectedProgramsAreFindings(t *testing.T) {
	h, c := released(t)
	agent := h.NewInstance(identity.Agent("stit.test", "workshop", "production", "belgrade-dc", "agent-web-1"))
	agent.Sync()
	udp := func(address string, port int, proto string) string {
		return strings.TrimSuffix(to(address, port, 2001, 1), "}") + fmt.Sprintf(`,"proto":%q}`, proto)
	}
	report := func(programs string) {
		agent.Inventory = json.RawMessage(strings.TrimSuffix(string(connections("web-1",
			to("10.0.5.10", 8443, 2001, 1), udp("10.0.5.10", 8443, "udp"), udp("10.0.0.2", 53, "udp"),
			udp("203.0.113.9", 443, "udp-connect"), udp("10.0.5.11", 1, "sctp"))), "}") + `,"programs":[` + programs + `]}`)
		agent.Sync()
	}
	report(`{"name":"sh","uid":2001,"count":2},{"name":"sh","uid":0,"count":9},{"name":"a\u0007b","uid":2001,"count":1},{"name":"","uid":2001,"count":1}`)
	got := dependenciesOf(t, h)
	if len(got) != 3 { // the key of the helper leaves the protocol out
		t.Fatalf("%+v", got)
	}
	r := h.Do("ana", "GET", "/v1/dependencies", nil)
	var body struct{ Dependencies []Dependency }
	if err := json.Unmarshal(r.Raw, &body); err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, d := range body.Dependencies {
		states[destinationKey(d.Proto, d.Address, d.Port)] = d.State
	}
	for k, state := range map[string]string{
		"10.0.5.10:8443":              DependencyApproved,
		"10.0.5.10:8443/udp":          DependencyUnapproved, // allowed over TCP only
		"10.0.0.2:53/udp":             DependencyUndetermined,
		"203.0.113.9:443/udp-connect": DependencyUndetermined,
	} {
		if states[k] != state {
			t.Errorf("%s: %q, want %q", k, states[k], state)
		}
	}
	if len(states) != 4 {
		t.Errorf("%v", states)
	}
	programs := func() int {
		return strings.Count(string(h.Do("ana", "GET", "/v1/findings", nil).Raw), `"unexpected-program"`)
	}
	if n := programs(); n != 1 {
		t.Errorf("%d findings about programs: %s", n, h.Do("ana", "GET", "/v1/findings", nil).Raw)
	}
	if r := h.Do("ana", "GET", "/v1/exposure/shop-public", nil); !strings.Contains(string(r.Raw), "outside the sandbox profile") {
		t.Errorf("the exposure of the shop does not mention it: %s", r.Raw)
	}

	// No more than fifty are kept.
	var many []string
	for i := range 2 * maxStarted {
		many = append(many, fmt.Sprintf(`{"name":"x%d","uid":2001,"count":1}`, i))
	}
	report(strings.Join(many, ","))
	if n := programs(); n != maxStarted {
		t.Errorf("%d findings about programs, want %d", n, maxStarted)
	}

	// The owner puts one on the list; the others are forgotten in time.
	agent.Inventory = nil
	src := strings.Replace(string(examples.Workshop("target")), "execute: [/usr/sbin/php-fpm, /usr/bin/php]", "execute: [/usr/sbin/php-fpm, /usr/bin/php, /bin/sh]", 1)
	if n, r := h.Release([]byte(src), c, agent); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if n := programs(); n != maxStarted-1 {
		t.Errorf("after the release: %d findings", n)
	}
	h.Advance(dependencyTTL + time.Hour)
	if n := programs(); n != 0 {
		t.Errorf("after a week: %d findings", n)
	}
}
