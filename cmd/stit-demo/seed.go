package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/signer"
)

const (
	tenant      = "workshop"
	environment = "production"
	site        = "belgrade-dc"
	trustDomain = "stit.test"

	// storyLength is how far back the seeded history starts.
	storyLength = 26 * time.Hour
	// sessionLength is the lifetime of a console sign-in.
	sessionLength = time.Hour
)

// world is what keeps running after the seed: the enforcement points that
// report to the control plane.
type world struct {
	h    *control.Harness
	live []*control.FakeInstance
	// inventory is what each host agent reports, by instance name.
	inventory map[string]json.RawMessage
	// probes are the isolation probe reports of each host agent.
	probes map[string]func() []control.ProbeEvidence
	seq    map[string]int64
}

// story walks the harness clock from the past to the present, calling the
// real API on the way. The first call that does not end as the story expects
// stops the seed: a demo that silently shows less than it claims is worse
// than one that does not start.
type story struct {
	h       *control.Harness
	w       *world
	started time.Time
	log     *slog.Logger
	err     error
}

// ago moves the clock to d before the present. Time only moves forward.
func (s *story) ago(d time.Duration) {
	if delta := s.started.Add(-d).Sub(s.h.Now()); delta > 0 {
		s.h.Advance(delta)
	}
}

// walk moves the clock to d before the present in steps short enough that
// the fleet never looks silent: during a rollout an instance that was handed
// the candidate and then went quiet halts the release.
func (s *story) walk(d time.Duration) {
	target := s.started.Add(-d)
	for {
		left := target.Sub(s.h.Now())
		if left <= 0 {
			return
		}
		if left > 20*time.Second {
			left = 20 * time.Second
		}
		s.h.Advance(left)
		for _, i := range s.w.live {
			i.Sync()
		}
	}
}

func (s *story) fail(what string, r control.Result) {
	if s.err == nil {
		s.err = fmt.Errorf("%s: %d %s", what, r.Status, strings.TrimSpace(string(r.Raw)))
	}
}

// ok calls the API as a user and expects success.
func (s *story) ok(what, user, method, path string, body any, opts ...control.Opt) control.Result {
	r := s.h.Do(user, method, path, body, opts...)
	if r.Status >= 300 {
		s.fail(what, r)
	}
	return r
}

// refused calls the API as a user and expects the request to be turned down
// with exactly this code. The refusal is the point: it is what the trail and
// the console then show.
func (s *story) refused(what, code, user, method, path string, body any, opts ...control.Opt) control.Result {
	r := s.h.Do(user, method, path, body, opts...)
	if r.Code() != code {
		s.fail(what+" (expected "+code+")", r)
	}
	return r
}

// either is for decisions that honestly depend on the hour the demo is
// started at (a time window in policy): both outcomes are real.
func (s *story) either(user, method, path string, body any, opts ...control.Opt) control.Result {
	return s.h.Do(user, method, path, body, opts...)
}

func str(r control.Result, path ...string) string {
	var cur any = r.Body
	for _, p := range path {
		m, _ := cur.(map[string]any)
		cur = m[p]
	}
	v, _ := cur.(string)
	return v
}

func (w *world) instance(id identity.ID) *control.FakeInstance {
	i := w.h.NewInstance(id)
	w.live = append(w.live, i)
	return i
}

// emit queues an event of an enforcement point, numbered the way a real one
// numbers them.
func (w *world) emit(i *control.FakeInstance, e audit.Event) {
	w.seq[i.ID.Name]++
	e.Seq, e.ID, e.Tenant = w.seq[i.ID.Name], grant.NewID(), tenant
	if e.Time == 0 {
		e.Time = w.h.Now().Unix()
	}
	i.Events = append(i.Events, e)
}

// syncAll lets every running enforcement point talk to the control plane
// (twice, so acknowledgements are delivered too).
func (w *world) syncAll() {
	for round := 0; round < 2; round++ {
		for _, i := range w.live {
			i.Sync()
		}
	}
}

// report makes the host agents send their inventory and probe results.
func (w *world) report() {
	for _, i := range w.live {
		if inv, ok := w.inventory[i.ID.Name]; ok {
			i.Inventory = inv
		}
		if p, ok := w.probes[i.ID.Name]; ok {
			i.Evidence = p()
		}
	}
}

// keepAlive is the life of the fleet after the seed: every instance syncs
// every few seconds, host agents repeat their reports once a minute, and the
// audit chain is anchored every ten minutes.
func (w *world) keepAlive(ctx context.Context, log *slog.Logger) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for round := 1; ; round++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if round%12 == 0 {
			w.report()
		}
		for _, i := range w.live {
			if r := i.Sync(); r.Status != http.StatusOK {
				log.Warn("instance sync failed", "instance", i.ID.Name, "status", r.Status)
			}
		}
		if round%120 == 0 {
			if _, err := w.h.Server.Checkpoint(ctx, tenant); err != nil {
				log.Warn("audit checkpoint failed", "error", err)
			}
		}
	}
}

func inventoryOf(host, kernel string, addrs []string, listeners ...string) json.RawMessage {
	type listener struct {
		Proto   string `json:"proto"`
		Family  string `json:"family"`
		Address string `json:"address"`
		Port    int    `json:"port"`
		Scope   string `json:"scope"`
		PID     int    `json:"pid"`
		Process string `json:"process"`
		UID     int    `json:"uid"`
	}
	var ls []listener
	for n, spec := range listeners {
		// "process:port:address", address decides family and scope.
		var l listener
		parts := strings.SplitN(spec, ":", 3)
		l.Proto, l.Process, l.Address, l.PID, l.UID = "tcp", parts[0], parts[2], 400+n*37, 100+n
		fmt.Sscanf(parts[1], "%d", &l.Port)
		l.Family, l.Scope = "ipv4", "any"
		if strings.Contains(l.Address, ":") {
			l.Family = "ipv6"
		}
		if l.Address == "127.0.0.1" || l.Address == "::1" {
			l.Scope = "loopback"
		}
		ls = append(ls, l)
	}
	raw, _ := json.Marshal(map[string]any{
		"collectedAt":  0,
		"host":         map[string]string{"hostname": host, "kernel": kernel, "os": "Ubuntu 24.04"},
		"capabilities": map[string]any{"cgroupV2": true, "seccomp": true, "landlockAbi": 4, "userNamespaces": false, "systemd": true, "bpfLsm": false, "nftables": true, "kvm": false},
		"listeners":    ls,
		"interfaces":   []map[string]any{{"name": "lo", "addresses": []string{"127.0.0.1/8", "::1/128"}}, {"name": "eth0", "addresses": addrs}},
	})
	return raw
}

// replaceOnce edits the example source and refuses to continue when the text
// it expected is not there, so a changed example cannot produce a revision
// that silently equals the previous one.
func replaceOnce(src, old, new string) (string, error) {
	if strings.Count(src, old) != 1 {
		return "", fmt.Errorf("the Workshop example no longer contains exactly one %q", old)
	}
	return strings.Replace(src, old, new, 1), nil
}

func seed(h *control.Harness, soak time.Duration, started time.Time, log *slog.Logger) (*world, error) {
	w := &world{h: h, inventory: map[string]json.RawMessage{}, probes: map[string]func() []control.ProbeEvidence{}, seq: map[string]int64{}}
	s := &story{h: h, w: w, started: started, log: log}

	// ---- a day ago: devices, the fleet, the first release -------------------
	for _, u := range []string{"olga", "vera", "oto", "ana", "hana", "mila", "luka", "sava", "lena", "s-2"} {
		if r := h.RegisterDevice(u); r.Status != http.StatusCreated {
			s.fail("register the device of "+u, r)
		}
	}
	conn1 := w.instance(identity.Connector(trustDomain, tenant, environment, site, "conn-bg-1"))
	conn2 := w.instance(identity.Connector(trustDomain, tenant, environment, site, "conn-bg-2"))
	agentDB := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-db-1"))
	agentAdmin := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-admin-1"))
	agentApp := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-app-1"))
	agentApp2 := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-app-2"))
	agentBrk1 := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-broker-1"))
	agentBrk2 := w.instance(identity.Agent(trustDomain, tenant, environment, site, "agent-broker-2"))
	w.instance(identity.Gateway(trustDomain, tenant, environment, "gw-edge-1"))
	w.instance(identity.Gateway(trustDomain, tenant, environment, "gw-edge-2"))
	w.instance(identity.Broker(trustDomain, tenant, environment, "orders-broker-1"))
	w.instance(identity.Broker(trustDomain, tenant, environment, "license-broker-1"))
	w.syncAll()

	// approve is the reviewer's part of the two-person rule: the approval
	// names the hash that was reviewed and carries a signature the
	// independent signer checks before it adds its own to any bundle.
	approve := func(reviewer string, number int, hash, comment string) {
		sig := signer.SignApproval(tenant, environment, hash, h.Devices[reviewer])
		s.ok(fmt.Sprintf("%s approves revision %d", reviewer, number), reviewer, "POST", fmt.Sprintf("/v1/policies/%d/approvals", number), map[string]any{"hash": hash, "comment": comment, "signature": sig})
	}
	// The example file opens with an empty line; a reviewer reading the
	// revision in the console should see the policy start at its first line.
	target := strings.TrimLeft(string(examples.Workshop("target")), "\n")
	rev1 := s.ok("olga proposes revision 1", "olga", "POST", "/v1/policies", map[string]any{"source": target, "summary": "Target state: web shop without a database account or a signing key; everything of value goes through brokers"})
	approve("vera", 1, str(rev1, "hash"), "Reviewed with the service owners; mandatory denies cover contractors and bulk license operations")
	zero := int64(0)
	s.ok("oto releases revision 1", "oto", "POST", "/v1/releases", map[string]any{"revision": 1, "hash": str(rev1, "hash"), "expectedStable": &zero, "note": "First release after read-only mode"})
	// Every instance takes the bundle, verifies it and confirms; the rollout
	// moves through its stages as the confirmations arrive.
	for round := 0; round < 12; round++ {
		for _, i := range w.live {
			i.Sync()
		}
		h.Server.Tick(context.Background(), tenant, environment)
	}
	if s.err != nil {
		return nil, s.err
	}

	s.ago(25*time.Hour + 50*time.Minute)
	s.ok("declare management access", "vera", "PUT", "/v1/management", map[string]any{"invariants": []map[string]string{
		{"service": "admin-ssh", "principal": "group:ops"}, {"service": "orders-db", "principal": "group:dba"},
	}}, control.Header("If-None-Match", "*"))

	// ---- inventory and evidence ---------------------------------------------
	s.ago(25*time.Hour + 40*time.Minute)
	// The database listens on loopback only; the connector on the same host
	// is the one way in.
	w.inventory[agentDB.ID.Name] = inventoryOf("db-1", "6.8.0-48-generic", []string{"10.0.4.12/24", "fe80::4:12/64"},
		"postgres:5432:127.0.0.1", "postgres:5432:::1", "stit-connector:7443:10.0.4.12")
	// The administration host still has sshd on every interface.
	w.inventory[agentAdmin.ID.Name] = inventoryOf("admin-1", "6.8.0-48-generic", []string{"10.0.4.20/24", "fe80::4:20/64"},
		"sshd:22:0.0.0.0", "sshd:22:::")
	w.inventory[agentApp.ID.Name] = inventoryOf("app-1", "6.8.0-48-generic", []string{"10.0.3.21/24"},
		"php-fpm:9000:127.0.0.1", "node:8080:127.0.0.1")
	w.inventory[agentBrk1.ID.Name] = inventoryOf("broker-1", "6.8.0-48-generic", []string{"10.0.5.10/24"},
		"orders-broker:8443:127.0.0.1")
	w.inventory[agentBrk2.ID.Name] = inventoryOf("broker-2", "6.8.0-48-generic", []string{"10.0.5.11/24"},
		"license-broker:9443:127.0.0.1")
	// The probes of the web shop's sandbox, as stit-sandbox reports them.
	var content struct {
		Workloads []struct {
			Name        string `json:"name"`
			ImageDigest string `json:"imageDigest"`
			Probes      []struct {
				ID     string `json:"id"`
				Kind   string `json:"kind"`
				Expect string `json:"expect"`
			} `json:"probes"`
		} `json:"workloads"`
	}
	if agentApp.Manifest == nil || json.Unmarshal(agentApp.Manifest.Content, &content) != nil {
		return nil, fmt.Errorf("the application host holds no bundle after the first release")
	}
	w.probes[agentApp.ID.Name] = func() []control.ProbeEvidence {
		var out []control.ProbeEvidence
		for _, wl := range content.Workloads {
			if wl.Name != "shop-web" {
				continue
			}
			type result struct {
				ID     string `json:"id"`
				Kind   string `json:"kind"`
				Expect string `json:"expect"`
				Actual string `json:"actual"`
				Errno  string `json:"errno,omitempty"`
				OK     bool   `json:"ok"`
			}
			var results []result
			for _, p := range wl.Probes {
				r := result{ID: p.ID, Kind: p.Kind, Expect: p.Expect, Actual: p.Expect, OK: true}
				if p.Expect == "denied" {
					r.Errno = "EACCES"
				}
				results = append(results, r)
			}
			raw, _ := json.Marshal(results)
			out = append(out, control.ProbeEvidence{Workload: wl.Name, Profile: "isolated", ImageDigest: wl.ImageDigest, Revision: agentApp.State.Revision,
				BundleHash: agentApp.State.Hash, Instance: agentApp.ID.Name, CollectedAt: h.Now().Unix(), Active: true, Passed: true, Results: raw})
		}
		return out
	}
	w.report()
	w.syncAll()

	s.ago(25*time.Hour + 30*time.Minute)
	s.ok("segment probe of orders-db", "oto", "POST", "/v1/evidence", map[string]any{"subject": "orders-db", "claim": exposure.ClaimPathSegment, "passed": true,
		"reference": "reachability probe from app-1 and broker-1, 16 Dec 2026", "detail": "port 5432 unreachable from both hosts of the private segment", "validDays": 30})
	s.ok("segment probe of license-broker", "oto", "POST", "/v1/evidence", map[string]any{"subject": "license-broker", "claim": exposure.ClaimPathSegment, "passed": true,
		"reference": "reachability probe from app-1, 16 Dec 2026", "detail": "port 9443 unreachable from the private segment", "validDays": 30})
	s.ago(25 * time.Hour)
	s.ok("first audit checkpoint", "oto", "POST", "/v1/audit/checkpoint", map[string]any{})

	// ---- everyday access -----------------------------------------------------
	session := func(user, service, purpose string) control.Result {
		return s.h.Do(user, "POST", "/v1/sessions", map[string]any{"service": service, "purpose": purpose}, h.WithProof(user))
	}
	// used records what the connector saw of a session that was opened.
	used := func(conn *control.FakeInstance, r control.Result, minutes int, in, out int64) {
		id, subject, service := str(r, "session", "id"), str(r, "session", "subject"), str(r, "session", "service")
		if id == "" {
			return
		}
		flow := grant.NewID()[:12]
		at := h.Now()
		w.emit(conn, audit.Event{Type: "flow.open", Time: at.Add(4 * time.Second).Unix(), Service: service, Subject: subject, Session: id, Flow: flow})
		w.emit(conn, audit.Event{Type: "flow.close", Time: at.Add(time.Duration(minutes) * time.Minute).Unix(), Service: service, Subject: subject, Session: id, Flow: flow, BytesIn: in, BytesOut: out})
	}
	allowed := func(what string, r control.Result) control.Result {
		if r.Status != http.StatusCreated {
			s.fail(what, r)
		}
		return r
	}
	deniedAs := func(what, code string, r control.Result) {
		if r.Code() != code {
			s.fail(what+" (expected "+code+")", r)
		}
	}

	s.ago(23 * time.Hour)
	used(conn1, allowed("mila opens orders-db", session("mila", "orders-db", "maintenance")), 18, 48_211, 1_930_442)
	s.ago(22*time.Hour + 30*time.Minute)
	deniedAs("a contractor asks for orders-db", "mandatory_deny", session("kosta", "orders-db", "maintenance"))
	deniedAs("support asks for orders-db", "no_matching_policy", session("sava", "orders-db", "incident"))

	// ---- an incident that was handled and closed -----------------------------
	s.ago(21 * time.Hour)
	for i := 0; i < 3; i++ {
		deniedAs("a contractor keeps asking for orders-db", "mandatory_deny", session("kosta", "orders-db", "incident"))
	}
	active := allowed("mila opens orders-db before the incident", session("mila", "orders-db", "maintenance"))
	inc1 := s.ok("open the first incident", "oto", "POST", "/v1/incidents", map[string]any{"title": "Unusual number of denied sign-ins on orders-db", "service": "orders-db", "severity": "high"})
	inc1ID := str(inc1, "id")
	s.ago(20*time.Hour + 57*time.Minute)
	s.ok("freeze orders-db", "oto", "POST", "/v1/incidents/"+inc1ID+"/contain", map[string]any{"action": "freeze-service", "reason": "Frozen until the origin of the attempts is confirmed"})
	used(conn1, active, 3, 2_114, 90_377)
	w.emit(conn1, audit.Event{Type: "flow.deny", Service: "orders-db", Subject: "mila", Session: str(active, "session", "id"), Reason: "session_revoked"})
	w.syncAll()
	s.ago(20*time.Hour + 50*time.Minute)
	deniedAs("orders-db is frozen", "service_frozen", session("mila", "orders-db", "incident"))
	s.ago(20*time.Hour + 10*time.Minute)
	s.ok("unfreeze orders-db", "oto", "POST", "/v1/incidents/"+inc1ID+"/contain", map[string]any{"action": "unfreeze-service", "reason": "The attempts come from a contractor account; a mandatory deny stopped them"})
	s.ago(20 * time.Hour)
	s.ok("close the first incident", "oto", "POST", "/v1/incidents/"+inc1ID+"/close", map[string]any{
		"summary":   "A contractor tried to access the orders database. No connection reached the destination; the service was frozen for 47 minutes.",
		"recovered": []string{"orders-db odmrznut", "sesije DBA tima ponovo izdate"}})

	// ---- applications asking for operations on behalf of customers ----------
	appKeys := map[string]ed25519.PrivateKey{"shop-web": keys.FromSeed("workload", 60).Private, "orders-api": keys.FromSeed("workload", 61).Private, "backup-bot": keys.FromSeed("workload", 62).Private}
	jwk := func(k ed25519.PrivateKey) json.RawMessage {
		raw, _ := json.Marshal(jose.NewJWK(k.Public().(ed25519.PublicKey)))
		return raw
	}
	operation := func(workload, token, op, rtype, rid string, amount int64, intent string) control.Result {
		body := map[string]any{"subjectToken": token, "resource": map[string]string{"type": rtype, "id": rid}, "intent": intent, "amount": amount, "jwk": jwk(appKeys[workload])}
		return h.AsPeer(identity.Workload(trustDomain, tenant, environment, workload), "POST", "/v1/operations/"+op+"/authorize", body)
	}
	granted := func(what string, r control.Result) {
		if r.Status != http.StatusOK {
			s.fail(what, r)
		}
	}
	s.ago(19 * time.Hour)
	granted("shop reads an order of c-77", operation("shop-web", "token-c-77", "order.read", "order", "o-1001", 0, ""))
	granted("shop reads an order of c-88", operation("shop-web", "token-c-88", "order.read", "order", "o-2001", 0, ""))
	granted("orders-api searches for c-77", operation("orders-api", "token-c-77", "order.search", "order", "c-77", 0, ""))
	granted("shop issues a licence", operation("shop-web", "token-c-77", "license.issue", "purchase", "p-501", 0, "issue-p-501"))
	granted("an analyst generates a report", operation("orders-api", "token-ana-analyst", "report.generate", "report", "2026-12-15", 0, ""))
	s.ago(18 * time.Hour)
	// What a taken-over web shop looks like from here: operations nobody
	// declared, and requests on behalf of nobody.
	deniedAs("bulk licence export", "mandatory_deny", operation("shop-web", "token-c-77", "license.export_all", "purchase", "*", 0, ""))
	deniedAs("a refund from the web shop", "no_matching_policy", operation("shop-web", "token-c-77", "order.refund", "order", "o-1001", 120000, "refund-o-1001"))
	deniedAs("an operation without a user", "identity_unverified", operation("shop-web", "not-a-token", "order.read", "order", "o-2001", 0, ""))
	deniedAs("an operation without a user", "identity_unverified", operation("shop-web", "not-a-token", "order.read", "order", "o-2002", 0, ""))

	// ---- a large refund that needs a second person ---------------------------
	s.ago(17 * time.Hour)
	refund := map[string]any{"workload": "orders-api", "resource": map[string]string{"type": "order", "id": "o-1001"}, "amount": 800000, "intent": "refund-o-1001-2026-12-17", "requester": "sava",
		"params": map[string]any{"orderId": "o-1001", "amount": 800000, "currency": "RSD"}}
	s.refused("support approves its own refund", "self_approval", "sava", "POST", "/v1/operations/order.refund/approvals", refund, h.WithProof("sava"))
	s.refused("a colleague without the role approves", "not_an_approver", "s-2", "POST", "/v1/operations/order.refund/approvals", refund, h.WithProof("s-2"))
	s.ok("the support lead approves the refund", "lena", "POST", "/v1/operations/order.refund/approvals", refund, h.WithProof("lena"))
	granted("the refund is authorised", operation("orders-api", "token-sava", "order.refund", "order", "o-1001", 800000, "refund-o-1001-2026-12-17"))

	// ---- a night-time emergency ---------------------------------------------
	s.ago(14 * time.Hour)
	bg1 := s.ok("emergency access at night", "hana", "POST", "/v1/break-glass", map[string]any{"service": "admin-ssh",
		"reason": "Disk on admin-1 is full and log rotation has stopped; regular access is outside its time window", "minutes": 20}, h.WithProof("hana"))
	used(conn2, bg1, 14, 9_870, 212_004)
	s.ago(12 * time.Hour)
	s.ok("second audit checkpoint", "oto", "POST", "/v1/audit/checkpoint", map[string]any{})
	w.syncAll()

	// ---- the working day ------------------------------------------------------
	s.ago(9 * time.Hour)
	used(conn1, allowed("mila opens orders-db", session("mila", "orders-db", "maintenance")), 24, 77_310, 3_402_118)
	used(conn2, s.either("hana", "POST", "/v1/sessions", map[string]any{"service": "admin-ssh", "purpose": "maintenance"}, h.WithProof("hana")), 41, 15_222, 610_930)
	s.ago(7*time.Hour + 20*time.Minute)
	deniedAs("licensing without the admin group", "no_matching_policy", session("luka", "license-broker", "incident"))
	deniedAs("a purpose that is not allowed", "purpose_not_allowed", session("mila", "orders-db", "export"))
	s.ago(6 * time.Hour)
	used(conn2, allowed("oto opens orders-broker", session("oto", "orders-broker", "incident")), 9, 3_310, 41_877)
	s.ago(4*time.Hour + 30*time.Minute)
	used(conn1, allowed("mila opens orders-db", session("mila", "orders-db", "incident")), 12, 20_008, 733_651)
	used(conn2, s.either("oto", "POST", "/v1/sessions", map[string]any{"service": "admin-ssh", "purpose": "maintenance"}, h.WithProof("oto")), 22, 8_114, 120_556)

	// The second application host stops reporting here and stays silent.
	s.ago(3*time.Hour + 10*time.Minute)
	w.syncAll()
	for n, i := range w.live {
		if i == agentApp2 {
			w.live = append(w.live[:n], w.live[n+1:]...)
			break
		}
	}

	// ---- delegated AI tasks ---------------------------------------------------
	ordersAPI := identity.Workload(trustDomain, tenant, environment, "orders-api")
	proofOf := func(k ed25519.PrivateKey, boundTo string) control.Opt {
		p, _ := grant.Prove(boundTo, control.ProofAudience, k, h.Now())
		return control.Header(control.ProofHeader, p)
	}
	taskKey := func(n byte) ed25519.PrivateKey { return keys.FromSeed("agent", n).Private }
	child := func(what, parent string, parentKey, key ed25519.PrivateKey, agent, task string, tools []string, budget, minutes int) string {
		r := h.AsPeer(ordersAPI, "POST", "/v1/delegations/"+parent+"/children", map[string]any{"agent": agent, "task": task, "tools": tools, "budget": budget, "minutes": minutes, "jwk": jwk(key)}, proofOf(parentKey, parent))
		if r.Status != http.StatusCreated {
			s.fail(what, r)
		}
		return str(r, "id")
	}
	spend := func(what string, key ed25519.PrivateKey, dlg, op, rid string, want int) {
		r := h.AsPeer(ordersAPI, "POST", "/v1/operations/"+op+"/authorize", map[string]any{"delegation": dlg, "resource": map[string]string{"type": "order", "id": rid}, "jwk": jwk(key)}, proofOf(key, dlg))
		if r.Status != want {
			s.fail(what, r)
		}
	}
	// One that ran in the morning and was ended by its owner.
	s.ago(3 * time.Hour)
	k1, k2 := taskKey(71), taskKey(72)
	watch := str(s.ok("c-88 hands a task to an assistant", "c-88", "POST", "/v1/delegations", map[string]any{"agent": "order-tracker", "task": "Track the status of order o-2001 and report when it ships",
		"tools": []string{"order.read", "order.search"}, "budget": 30, "minutes": 600, "jwk": jwk(k1)}), "id")
	watchChild := child("the tracker delegates", watch, k1, k2, "status-poller", "Check the status every 15 minutes", []string{"order.read"}, 12, 600)
	spend("the tracker reads", k1, watch, "order.read", "o-2001", http.StatusOK)
	spend("the poller reads", k2, watchChild, "order.read", "o-2001", http.StatusOK)
	spend("the poller reads", k2, watchChild, "order.read", "o-2001", http.StatusOK)
	spend("the poller searches without the tool", k2, watchChild, "order.search", "c-88", http.StatusForbidden)
	s.ago(2*time.Hour + 30*time.Minute)
	s.ok("c-88 ends the task", "c-88", "POST", "/v1/delegations/"+watch+"/revoke", map[string]any{"reason": "The order has arrived; the task is no longer needed"})
	spend("the poller is cut off with its parent", k2, watchChild, "order.read", "o-2001", http.StatusForbidden)
	w.syncAll()

	// One that is running now: three levels, spending one budget.
	s.ago(55 * time.Minute)
	k3, k4, k5 := taskKey(73), taskKey(74), taskKey(75)
	shop := str(s.ok("c-77 hands a task to an assistant", "c-77", "POST", "/v1/delegations", map[string]any{"agent": "shopping-assistant", "task": "Find my orders from December and check which have not been delivered yet",
		"tools": []string{"order.read", "order.search"}, "budget": 60, "minutes": 120, "jwk": jwk(k3)}), "id")
	spend("the assistant reads", k3, shop, "order.read", "o-1001", http.StatusOK)
	s.ago(50 * time.Minute)
	search := child("the assistant delegates the search", shop, k3, k4, "search-helper", "Search the customer's orders for December 2026", []string{"order.search", "order.refund", "license.issue"}, 1000, 600)
	spend("the helper searches", k4, search, "order.search", "c-77", http.StatusOK)
	spend("the helper searches", k4, search, "order.search", "c-77", http.StatusOK)
	spend("the helper asks for a refund it was never given", k4, search, "order.refund", "o-1001", http.StatusForbidden)
	s.ago(46 * time.Minute)
	summary := child("the helper delegates the summary", search, k4, k5, "summarizer", "Summarize the search results in three sentences", []string{"order.search"}, 15, 30)
	spend("the summarizer searches", k5, summary, "order.search", "c-77", http.StatusOK)
	spend("the assistant reads", k3, shop, "order.read", "o-1002", http.StatusOK)
	spend("the assistant reads", k3, shop, "order.read", "o-1003", http.StatusOK)

	// An operator's backup task that may open exactly one service.
	s.ago(44 * time.Minute)
	k6 := taskKey(76)
	backup := str(s.ok("oto hands the backup to a bot", "oto", "POST", "/v1/delegations", map[string]any{"agent": "backup-bot", "task": "Back up the admin-1 configuration before the policy release",
		"tools": []string{"connect:admin-ssh"}, "budget": 4, "minutes": 90, "jwk": jwk(k6)}), "id")
	bot := identity.Workload(trustDomain, tenant, environment, "backup-bot")
	// Allowed inside the time window of the rule, refused outside: both are
	// what the policy says.
	h.AsPeer(bot, "POST", "/v1/delegations/"+backup+"/sessions", map[string]any{"service": "admin-ssh", "purpose": "backup", "jwk": jwk(k6)}, proofOf(k6, backup))
	if r := h.AsPeer(bot, "POST", "/v1/delegations/"+backup+"/sessions", map[string]any{"service": "orders-db", "purpose": "backup", "jwk": jwk(k6)}, proofOf(k6, backup)); r.Code() != "tool_not_delegated" {
		s.fail("the backup bot reaches for the database (expected tool_not_delegated)", r)
	}

	// ---- a second revision: proposed, reviewed, released in stages ------------
	s.ago(42 * time.Minute)
	src2, err := replaceOnce(target, "  maxRisk: medium\n  maxSessionSeconds: 1800\n  budgets: {sessionsPerPrincipalPerHour: 6, sessionsPerServicePerHour: 30}",
		"  maxRisk: low\n  maxSessionSeconds: 900\n  budgets: {sessionsPerPrincipalPerHour: 4, sessionsPerServicePerHour: 20}")
	if err != nil {
		return nil, err
	}
	if src2, err = replaceOnce(src2, "  principals: [\"group:ops\"]\n  purposes: [incident]\n  requireDevice: true\n  maxSessionSeconds: 1800",
		"  principals: [\"group:ops\"]\n  purposes: [incident]\n  requireDevice: true\n  requireFreshAuthSeconds: 900\n  maxSessionSeconds: 900"); err != nil {
		return nil, err
	}
	rev2 := s.ok("olga proposes revision 2", "olga", "POST", "/v1/policies", map[string]any{"source": src2, "summary": "Shorter sessions and a lower risk threshold for orders-db; fresh sign-in for orders-broker"})
	hash2 := str(rev2, "hash")
	s.ago(36 * time.Minute)
	approve("vera", 2, hash2, "Only narrows permissions; simulation over recorded decisions shows no new allows")

	// ---- an incident that is still open ---------------------------------------
	s.ago(34 * time.Minute)
	inc2 := s.ok("open the second incident", "vera", "POST", "/v1/incidents", map[string]any{"title": "Contractor account is again requesting access to the orders database", "service": "orders-db", "severity": "medium"})
	inc2ID := str(inc2, "id")
	deniedAs("a contractor asks for orders-db", "mandatory_deny", session("kosta", "orders-db", "maintenance"))
	deniedAs("a contractor asks for license-broker", "mandatory_deny", session("kosta", "license-broker", "incident"))
	s.ago(31 * time.Minute)
	s.ok("revoke the contractor", "oto", "POST", "/v1/subjects/kosta/revoke", map[string]any{"reason": "Contract expired on 15 Dec; the account has not yet been disabled at the identity provider", "incident": inc2ID})
	w.syncAll()

	s.ago(24 * time.Minute)
	stray := allowed("mila opens orders-db", session("mila", "orders-db", "maintenance"))
	used(conn1, stray, 3, 1_204, 18_330)
	s.ago(20 * time.Minute)
	s.ok("end a session during the incident", "oto", "POST", "/v1/sessions/"+str(stray, "session", "id")+"/revoke", map[string]any{"reason": "Session opened during the incident without notice; reopen it with purpose \"incident\"", "incident": inc2ID})
	w.emit(conn1, audit.Event{Type: "flow.deny", Service: "orders-db", Subject: "mila", Session: str(stray, "session", "id"), Reason: "session_revoked"})
	w.syncAll()
	s.ago(17 * time.Minute)
	used(conn1, allowed("mila opens orders-db for the incident", session("mila", "orders-db", "incident")), 6, 5_870, 244_190)

	// A third proposal that widens access and waits for its review.
	s.ago(15 * time.Minute)
	src3, err := replaceOnce(src2, "principals: [\"group:ops\", \"agent:backup-bot\"]", "principals: [\"group:ops\", \"group:contractors\", \"agent:backup-bot\"]")
	if err != nil {
		return nil, err
	}
	s.ok("olga proposes revision 3", "olga", "POST", "/v1/policies", map[string]any{"source": src3, "summary": "Temporary contractor access to admin-ssh for a migration"})

	s.ago(13 * time.Minute)
	used(conn2, allowed("oto opens orders-broker", session("oto", "orders-broker", "incident")), 4, 2_020, 30_114)

	// ---- the staged release of revision 2 --------------------------------------
	s.ago(12 * time.Minute)
	h.Server.Config.Soak = soak
	one := int64(1)
	s.ok("oto releases revision 2", "oto", "POST", "/v1/releases", map[string]any{"revision": 2, "hash": hash2, "expectedStable": &one, "stages": []int{5, 25, 100},
		"note": "Gradual: one instance, a quarter, all. Rollback: halt the release — instances receive revision 1 as a new signed bundle."})
	w.syncAll()

	s.walk(8 * time.Minute)
	bg2 := s.ok("emergency access during the release", "hana", "POST", "/v1/break-glass", map[string]any{"service": "admin-ssh",
		"reason": "Checking the sshd configuration on admin-1 during the policy release, outside the regular window", "incident": inc2ID, "minutes": 30}, h.WithProof("hana"))
	used(conn2, bg2, 5, 1_911, 22_480)
	s.walk(5 * time.Minute)
	deniedAs("licensing without the admin group", "no_matching_policy", session("luka", "license-broker", "incident"))
	deniedAs("support asks for orders-db", "no_matching_policy", session("sava", "orders-db", "maintenance"))
	s.walk(2 * time.Minute)
	s.ok("third audit checkpoint", "oto", "POST", "/v1/audit/checkpoint", map[string]any{})

	// ---- the present ---------------------------------------------------------
	s.walk(0)
	h.Real = true
	w.report()
	w.syncAll()
	if s.err != nil {
		return nil, s.err
	}
	log.Info("demo seeded", "instances", len(w.live)+1, "story", storyLength.String())
	return w, nil
}
