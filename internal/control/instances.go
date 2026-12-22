package control

import (
	"encoding/json"
	"errors"
	"github.com/brstic/stit/internal/anomaly"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/lease"
	"github.com/brstic/stit/internal/netguard"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/timing"
)

// SyncRequest is what an instance reports (contracts §7).
type SyncRequest struct {
	Instance        string `json:"instance"`
	Kind            string `json:"kind"`
	Version         string `json:"version"`
	Revision        int64  `json:"revision"`
	BundleHash      string `json:"bundleHash"`
	RevocationEpoch int64  `json:"revocationEpoch"`
	Wait            int    `json:"wait"`
	// SentAt is the instance's clock (unix seconds) when it asked.
	SentAt    int64           `json:"sentAt"`
	Acks      []bundle.Ack    `json:"acks"`
	Events    []audit.Event   `json:"events"`
	Inventory json.RawMessage `json:"inventory"`
	Evidence  []ProbeEvidence `json:"evidence"`
	// Latency counts decision times since Policy became active there.
	Latency *struct {
		Policy string        `json:"policy"`
		Counts timing.Counts `json:"counts"`
	} `json:"latency"`
	// Answers counts how long the applications behind took to answer.
	Answers *struct {
		Policy string        `json:"policy"`
		Counts timing.Counts `json:"counts"`
		Failed int64         `json:"failed"`
	} `json:"answers"`
}

// MaxClockSkew is the difference, in seconds, that grants, proofs and leases
// tolerate. An instance beyond it refuses good ones, or - when it is behind -
// accepts what has expired.
const MaxClockSkew = 5

func skewed(seconds int64) bool { return seconds > MaxClockSkew || seconds < -MaxClockSkew }

// SyncResponse is the control plane's answer.
type SyncResponse struct {
	Bundle      json.RawMessage `json:"bundle"`
	Revocations json.RawMessage `json:"revocations"`
	Lease       string          `json:"lease"`
	EventsAcked int64           `json:"eventsAcked"`
}

// ProbeEvidence is the result of isolation probes run inside a sandbox
// (contracts §7.2).
type ProbeEvidence struct {
	Workload    string          `json:"workload"`
	Profile     string          `json:"profile"`
	ImageDigest string          `json:"imageDigest"`
	Revision    int64           `json:"revision"`
	BundleHash  string          `json:"bundleHash"`
	Instance    string          `json:"instance"`
	CollectedAt int64           `json:"collectedAt"`
	Active      bool            `json:"active"`
	Passed      bool            `json:"passed"`
	Results     json.RawMessage `json:"results"`
}

// Inventory is the read-only discovery report of a host agent (contracts §9).
type Inventory struct {
	CollectedAt int64 `json:"collectedAt"`
	Host        struct {
		Hostname string `json:"hostname"`
		Kernel   string `json:"kernel"`
		OS       string `json:"os"`
	} `json:"host"`
	Capabilities map[string]any `json:"capabilities"`
	Listeners    []struct {
		Proto   string `json:"proto"`
		Family  string `json:"family"`
		Address string `json:"address"`
		Port    int    `json:"port"`
		Scope   string `json:"scope"`
		PID     int    `json:"pid"`
		Process string `json:"process"`
		UID     int    `json:"uid"`
	} `json:"listeners"`
	UnixSockets []struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		UID  int    `json:"uid"`
		GID  int    `json:"gid"`
	} `json:"unixSockets"`
	Interfaces []struct {
		Name      string   `json:"name"`
		Addresses []string `json:"addresses"`
	} `json:"interfaces"`
	// Connections are the outbound connections open at that moment, or all
	// since the last report when stit-watcher runs on the host.
	Connections []struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		UID     int    `json:"uid"`
		Count   int    `json:"count"`
		// Proto is empty for TCP, "udp" for datagrams that were sent and
		// "udp-connect" for a UDP socket that was given an address.
		Proto string `json:"proto"`
	} `json:"connections"`
	// Programs are those that accounts with a list of programs started and
	// that are not on it, since the last report; a host reports them only
	// when stit-watcher runs there.
	Programs []struct {
		Name  string `json:"name"`
		UID   int    `json:"uid"`
		Count int    `json:"count"`
	} `json:"programs"`
}

func instanceError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "status": status}})
}

// sync is the control channel of connectors, agents and the Go enforcement
// points. The identity comes from the client certificate; the body cannot
// claim to be somebody else.
func (s *Server) sync(w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(store.Report(r.Context()))
	var measured measures
	peer, err := s.Peer(r)
	if err != nil {
		instanceError(w, http.StatusUnauthorized, "identity_required")
		return
	}
	switch peer.Role {
	case identity.RoleConnector, identity.RoleAgent, identity.RoleGateway, identity.RoleBroker:
	default:
		instanceError(w, http.StatusForbidden, "role_not_allowed")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		instanceError(w, http.StatusRequestEntityTooLarge, "body_too_large")
		return
	}
	var req SyncRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		instanceError(w, http.StatusBadRequest, "body_malformed")
		return
	}
	if req.Instance != peer.Name {
		instanceError(w, http.StatusForbidden, "instance_mismatch")
		return
	}
	tenant, env := peer.Tenant, peer.Environment
	ctx := r.Context()
	now := s.now()
	var resp SyncResponse
	// held is the epoch before the evidence of this report was looked at.
	var epoch, held int64

	err = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		var inst Instance
		ver, err := tx.GetDoc(kindInstance, envID(env, peer.Name), &inst)
		if was, perr := identity.Parse(inst.Identity); err == nil && perr == nil && was.TrustDomain != peer.TrustDomain {
			// The record is of an installation whose CA was given up; the
			// one in use signs for its own trust domain only. Nothing the
			// record says holds for the instance that has come instead.
			if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: peer.String(), Action: "instance.replaced", Resource: "instance/" + peer.Name, Outcome: "ok", Reason: "trust_domain_changed", Detail: mustJSON(map[string]any{"was": inst.Identity})}); err != nil {
				return err
			}
			inst = Instance{Name: peer.Name, Kind: peer.Role, Site: peer.Site, Environment: env, Identity: peer.String(), FirstSeen: now, Order: instanceOrder(peer.Name)}
		} else if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
			inst = Instance{Name: peer.Name, Kind: peer.Role, Site: peer.Site, Environment: env, Identity: peer.String(), FirstSeen: now, Order: instanceOrder(peer.Name)}
			if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: peer.String(), Action: "instance.join", Resource: "instance/" + peer.Name, Outcome: "ok", Detail: mustJSON(map[string]any{"kind": peer.Role, "site": peer.Site, "version": req.Version})}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		if inst.Identity != peer.String() {
			// The same name with another identity (another site or role) is
			// not the same instance.
			return fail(http.StatusForbidden, "instance_mismatch", "")
		}
		inst.Version, inst.LastSeen = req.Version, now
		if req.SentAt > 0 {
			was := skewed(inst.ClockSkew)
			inst.ClockSkew = req.SentAt - now.Unix()
			if is := skewed(inst.ClockSkew); is != was {
				outcome := "ok"
				if is {
					outcome = "deny"
				}
				if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: peer.String(), Action: "instance.clock", Resource: "instance/" + peer.Name, Outcome: outcome, Detail: mustJSON(map[string]any{"skewSeconds": inst.ClockSkew})}); err != nil {
					return err
				}
			}
		}
		// The record shows what the instance holds now, not the best it ever
		// held: one restored from an old backup reports an old revision and
		// an old revocation epoch, and must be brought forward again.
		if req.Revision < inst.Revision || req.RevocationEpoch < inst.RevocationEpoch {
			if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: peer.String(), Action: "instance.regressed", Resource: "instance/" + peer.Name, Outcome: "deny", Reason: "state_older_than_reported_before",
				Detail: mustJSON(map[string]any{"revision": req.Revision, "was": inst.Revision, "revocationEpoch": req.RevocationEpoch, "wasEpoch": inst.RevocationEpoch})}); err != nil {
				return err
			}
			inst.Active = nil
		}
		inst.Revision, inst.BundleHash, inst.RevocationEpoch = req.Revision, req.BundleHash, req.RevocationEpoch
		for i := range req.Acks {
			a := req.Acks[i]
			a.Instance = peer.Name
			// A bundle the instance could not even read carries no revision
			// number it could report. While a candidate is on its way to
			// this instance, such a rejection counts against the candidate:
			// whatever arrived instead of it, the instance does not run it,
			// and a rollout must not wait for that for ever.
			if a.Status == "rejected" && a.Revision == 0 && inst.Issued != nil && (inst.Active == nil || inst.Active.Hash != inst.Issued.Policy.Hash) {
				a.Revision = inst.Issued.Revision
			}
			if inst.Issued == nil || a.Revision != inst.Issued.Revision {
				// An answer about a bundle this control plane did not send to
				// the instance: something else is offering it bundles (a
				// replay, a cache, a forged channel). It changes nothing
				// here, and it is not ignored.
				if err := tx.AppendAudit(&store.AuditEvent{Source: peer.Name, Actor: peer.String(), Action: "bundle.foreign", Resource: "instance/" + peer.Name, Outcome: "deny", Reason: string(a.Reason), Detail: mustJSON(a)}); err != nil {
					return err
				}
				continue
			}
			inst.Ack = &a
			outcome := "ok"
			if a.Status == "active" {
				p := inst.Issued.Policy
				inst.Active = &p
			} else {
				outcome = "deny"
			}
			if err := tx.AppendAudit(&store.AuditEvent{Source: peer.Name, Actor: peer.String(), Action: "bundle.ack", Resource: "instance/" + peer.Name, Outcome: outcome, Reason: string(a.Reason), Detail: mustJSON(a)}); err != nil {
				return err
			}
		}
		fresh, _, gap := inst.Events.Accept(req.Events)
		if gap != nil {
			inst.EventGaps++
			if err := tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "audit", Action: "audit.gap", Resource: "instance/" + peer.Name, Outcome: "deny", Reason: "events_missing", Detail: mustJSON(gap)}); err != nil {
				return err
			}
		}
		measured = measures{}
		policyNow := ""
		if inst.Active != nil {
			policyNow = inst.Active.Hash
		}
		if inst.Outcomes.Policy != policyNow {
			inst.OutcomesBefore, inst.Outcomes = inst.Outcomes, Outcomes{Policy: policyNow}
			inst.LatencyBefore, inst.Latency = inst.Latency, nil
			inst.AnswersBefore, inst.Answers = inst.Answers, Answers{}
		}
		// The counts are totals, so a repeated report changes nothing.
		if l := req.Latency; l != nil && policyNow != "" && l.Policy == policyNow && l.Counts.Valid() {
			inst.Latency = l.Counts
		}
		if a := req.Answers; a != nil && policyNow != "" && a.Policy == policyNow && a.Counts.Valid() && a.Failed >= 0 && a.Failed <= a.Counts.Total() {
			inst.Answers = Answers{Counts: a.Counts, Failed: a.Failed}
		}
		for _, e := range fresh {
			inst.Outcomes.Events++
			// Only a broker knows what an operation cost and returned.
			if peer.Role == identity.RoleBroker && e.Type == "broker.operation" {
				for _, metric := range []string{"cost", "objects"} {
					n, _ := e.Detail[metric].(float64)
					measured.add(anomaly.Identity, e.Subject, metric, int64(min(max(n, 0), maxMeasure)))
				}
			}
			outcome := "ok"
			if strings.HasSuffix(e.Type, ".deny") || strings.HasSuffix(e.Type, ".refused") || e.Type == "lease.lost" || e.Type == "sandbox.inactive" {
				outcome = "deny"
				inst.Outcomes.Denied++
				if e.Subject != "" {
					w, _ := e.Detail["workload"].(string)
					measured.add(anomaly.Identity, e.Subject, "refused", 1)
					measured.add(anomaly.Process, w, "refused", 1)
				}
			}
			if err := tx.AppendAudit(&store.AuditEvent{
				ID: e.ID, Source: peer.Name, SourceSeq: e.Seq, Time: time.Unix(e.Time, 0), Actor: e.Subject, Action: e.Type,
				Resource: resourceOf(e), Outcome: outcome, Reason: e.Reason, TraceID: e.Flow, Detail: mustJSON(e),
			}); err != nil && !errors.Is(err, store.ErrConflict) {
				return err
			}
		}
		resp.EventsAcked = inst.Events.Contiguous
		if len(req.Inventory) > 0 && peer.Role == identity.RoleAgent {
			inst.Inventory = req.Inventory
			if err := s.absorbInventory(tx, env, &inst, req.Inventory); err != nil {
				return err
			}
		}
		held = math.MaxInt64
		if len(req.Evidence) > 0 {
			before, err := tx.Revocations(env)
			if err != nil {
				return err
			}
			held = before.Epoch
		}
		for _, ev := range req.Evidence {
			if err := s.absorbProbe(tx, env, &inst, ev); err != nil {
				return err
			}
		}
		rset, err := tx.Revocations(env)
		if err != nil {
			return err
		}
		epoch = rset.Epoch
		if err := s.noteEpoch(tx, env, peer.Name, req.RevocationEpoch, rset.Epoch); err != nil {
			return err
		}
		_, err = tx.PutDoc(kindInstance, envID(env, peer.Name), inst, ver)
		return err
	})
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			instanceError(w, ae.Status, ae.Code)
			return
		}
		s.Log.Error("sync failed", "instance", peer.Name, "error", err)
		instanceError(w, http.StatusServiceUnavailable, "control_unavailable")
		return
	}
	if epoch > held {
		s.wake(tenant + "/" + env)
	}
	s.Tick(ctx, tenant, env)
	for _, m := range measured.sorted() {
		s.observe(ctx, tenant, env, m.scope, m.key, m.metric, measured[m])
	}

	fill := func() bool {
		something := false
		if env0, err := s.bundleFor(ctx, tenant, env, peer.Name); err != nil {
			s.Log.Error("bundle not issued", "instance", peer.Name, "error", err)
		} else if env0 != nil {
			resp.Bundle = env0.Marshal()
			something = true
		}
		var rset revocation.Set
		s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			var err error
			rset, err = tx.Revocations(env)
			return err
		})
		epoch = rset.Epoch
		if rset.Epoch > req.RevocationEpoch {
			n, err := revocation.SealNotice(revocation.Notice{Tenant: tenant, Environment: env, IssuedAt: s.now().Unix(), Set: rset}, s.Keys.Revocation.ID, s.Keys.Revocation.Signer())
			if err == nil {
				resp.Revocations = n.Marshal()
				something = true
			}
		}
		return something
	}
	// Listening starts before looking: what happens in between is not lost.
	wake := s.hub.wait(tenant + "/" + env)
	if !fill() && req.Wait > 0 {
		wait := time.Duration(req.Wait) * time.Second
		if max := s.Config.LeaseTTL / 3; wait > max {
			wait = max
		}
		if s.deaf.Load() {
			wait = min(wait, deafWait)
		}
		timer := time.NewTimer(wait)
		select {
		case <-wake:
			fill()
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}
	var issuedRev int64
	s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		var inst Instance
		if _, err := tx.GetDoc(kindInstance, envID(env, peer.Name), &inst); err == nil && inst.Issued != nil {
			issuedRev = inst.Issued.Revision
		}
		return nil
	})
	resp.Lease, err = lease.Issue(lease.Claims{Issuer: s.Config.Issuer, Instance: peer.Name, Tenant: tenant, Environment: env, Revision: issuedRev, RevocationEpoch: epoch},
		s.Config.LeaseTTL, s.now(), s.Keys.Lease.ID, s.Keys.Lease.Signer())
	if err != nil {
		instanceError(w, http.StatusServiceUnavailable, "control_unavailable")
		return
	}
	if resp.Bundle == nil {
		resp.Bundle = json.RawMessage("null")
	}
	if resp.Revocations == nil {
		resp.Revocations = json.RawMessage("null")
	}
	writeJSON(w, http.StatusOK, nil, resp)
}

func resourceOf(e audit.Event) string {
	switch {
	case e.Service != "":
		return "service/" + e.Service
	case e.Session != "":
		return "session/" + e.Session
	}
	return ""
}

// absorbProbe turns a probe report into evidence about the workload's
// containment. Evidence is tied to the policy and image it was collected on.
func (s *Server) absorbProbe(tx store.Tx, env string, inst *Instance, p ProbeEvidence) error {
	if inst.Kind != identity.RoleAgent || inst.Issued == nil {
		return nil
	}
	collected := time.Unix(p.CollectedAt, 0)
	now := s.now()
	if p.CollectedAt == 0 || collected.After(now.Add(time.Minute)) {
		collected = now
	}
	// The policy the evidence speaks about is the one the instance runs.
	hash := inst.Issued.Policy.Hash
	if inst.Active != nil {
		hash = inst.Active.Hash
	}
	doc := evidenceDoc{
		Evidence: exposure.Evidence{
			Subject: p.Workload, Claim: exposure.ClaimSandboxIsolation, Passed: p.Active && p.Passed, Active: p.Active, PolicyHash: hash,
			ImageDigest: p.ImageDigest, Source: "probe:" + inst.Name, CollectedAt: collected, ExpiresAt: collected.Add(24 * time.Hour),
		},
		ID: "probe-" + inst.Name + "-" + p.Workload, Instance: inst.Name, Results: p.Results,
	}
	if !p.Active {
		doc.Detail = "the sandbox profile is not active on this host"
	} else if !p.Passed {
		doc.Detail = "at least one isolation probe did not have the expected outcome"
	}
	if _, err := tx.PutDoc(kindEvidence, envID(env, doc.ID), doc, store.AnyVersion); err != nil {
		return err
	}
	outcome := "ok"
	if !doc.Passed {
		outcome = "deny"
	}
	if !doc.Passed {
		if err := s.reactToWeakIsolation(tx, env, inst, p.Workload, doc.Detail); err != nil {
			return err
		}
	}
	return tx.AppendAudit(&store.AuditEvent{Source: inst.Name, Actor: inst.Identity, Action: "evidence.sandbox", Resource: "workload/" + p.Workload, Outcome: outcome, Reason: doc.Detail, Detail: mustJSON(map[string]any{"imageDigest": p.ImageDigest, "policyHash": hash, "active": p.Active, "passed": p.Passed})})
}

// reactToWeakIsolation cuts off a workload whose policy asks for that. Only
// the agent of the workload's own site is believed. Every failing report moves
// the cut-off on, so a certificate renewed by a machine meanwhile is void too;
// the services are frozen once per incident, so that a person who unfreezes
// one is not overruled by the next report.
func (s *Server) reactToWeakIsolation(tx store.Tx, env string, inst *Instance, workload, why string) error {
	_, res, _, err := s.stable(tx, tx.Tenant(), env)
	if err != nil || res == nil {
		return err
	}
	w := res.Set.Workloads[workload]
	if w == nil || w.Spec.OnWeakIsolation != "revoke" || w.Spec.Site != inst.Site {
		return nil
	}
	const by = "weak-isolation"
	epoch, err := s.revoke(tx, env, revocation.Set{Workloads: map[string]int64{workload: s.now().Unix()}})
	if err != nil {
		return err
	}
	incidents, err := listEnv[Incident](tx, kindIncident, env)
	if err != nil {
		return err
	}
	for _, x := range incidents {
		if x.Workload == workload && x.OpenedBy == by && x.ClosedAt == nil {
			return nil
		}
	}
	inc := Incident{ID: "inc-" + grant.NewID()[:12], Title: "Isolation of " + workload + " is not in force", Workload: workload, Severity: "high", OpenedBy: by, OpenedAt: s.now()}
	var frozen, ended []string
	for _, name := range res.Set.ServiceNames() {
		if res.Set.Services[name].Spec.Workload != workload {
			continue
		}
		x, e, err := s.contain(tx, env, name, inc.ID, by, why, true)
		if err != nil {
			return err
		}
		frozen, ended, epoch = append(frozen, name), append(ended, x...), max(epoch, e)
	}
	if len(frozen) > 0 {
		inc.Service = frozen[0]
	}
	if _, err := tx.PutDoc(kindIncident, envID(env, inc.ID), inc, store.MustCreate); err != nil {
		return err
	}
	return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: by, Action: "workload.revoke", Resource: "workload/" + workload, Outcome: "ok", Reason: why,
		Detail: mustJSON(map[string]any{"incident": inc.ID, "agent": inst.Name, "frozen": frozen, "ended": ended, "epoch": epoch})})
}

// absorbInventory compares what the host reports with what policy declares.
// It produces findings (a private service listening where it should not) and
// evidence (the listener is confined to loopback), and it never raises a
// protection level on its own guess: a segment nobody looked at stays
// unverified.
func (s *Server) absorbInventory(tx store.Tx, env string, inst *Instance, raw json.RawMessage) error {
	var inv Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil // a malformed inventory proves nothing
	}
	_, res, _, err := s.stable(tx, tx.Tenant(), env)
	if err != nil || res == nil {
		return err
	}
	owner := accounts(inst, res)
	if err := s.absorbConnections(tx, env, inst, owner, &inv); err != nil {
		return err
	}
	if err := s.absorbPrograms(tx, env, inst, owner, &inv); err != nil {
		return err
	}
	local := map[string]bool{}
	for _, ifc := range inv.Interfaces {
		for _, a := range ifc.Addresses {
			local[strings.SplitN(a, "/", 2)[0]] = true
		}
	}
	now := s.now()
	for _, name := range res.Set.ServiceNames() {
		svc := res.Set.Services[name]
		if svc.Spec.Exposure != "private" || svc.Spec.Site != inst.Site {
			continue
		}
		host, port := splitHostPort(svc.Spec.Destination)
		if !local[host] && !netguard.IsLoopbackHost(host) {
			continue // the service does not run on this host
		}
		proto := "tcp"
		if svc.Spec.Protocol == policy.ProtocolUDP {
			proto = protoUDP
		}
		var open []string
		seen := map[string]bool{}
		for _, l := range inv.Listeners {
			if l.Port != port || l.Proto != proto {
				continue
			}
			seen[l.Family] = true
			if l.Scope != "loopback" {
				open = append(open, l.Family+" "+l.Address+":"+strconv.Itoa(l.Port)+" ("+l.Process+")")
			}
		}
		fid := "listener-" + inst.Name + "-" + name
		if len(open) > 0 {
			sort.Strings(open)
			f := exposure.Finding{ID: fid, Kind: "direct-listener", Subject: name, Severity: "high", SeenAt: now,
				Detail: "listens outside the loopback address: " + strings.Join(open, ", ") + " — a path around the connector depends on network rules that have not been verified"}
			if _, err := tx.PutDoc(kindFinding, envID(env, fid), f, store.AnyVersion); err != nil {
				return err
			}
		} else if err := tx.DeleteDoc(kindFinding, envID(env, fid)); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		// What the inventory proves: on this host, for the address families
		// that have a listener, the service is reachable from loopback only.
		for _, fam := range []string{"ipv4", "ipv6"} {
			passed := len(open) == 0 && len(seen) > 0
			id := "path-" + fam + "-" + inst.Name + "-" + name
			detail := "listens on the loopback address only"
			if !seen[fam] {
				detail = "no listener for this address family"
			}
			if !passed {
				detail = "a listener is reachable outside the loopback address"
			}
			doc := evidenceDoc{Evidence: exposure.Evidence{
				Subject: name, Claim: exposure.ClaimPath(fam), Passed: passed, Active: true, PolicyHash: res.Hash, Network: exposure.NetworkFingerprint(svc),
				Source: "inventory:" + inst.Name, CollectedAt: now, ExpiresAt: now.Add(24 * time.Hour), Detail: detail,
			}, ID: id, Instance: inst.Name}
			if _, err := tx.PutDoc(kindEvidence, envID(env, id), doc, store.AnyVersion); err != nil {
				return err
			}
		}
	}
	return nil
}

func splitHostPort(dest string) (string, int) {
	i := strings.LastIndex(dest, ":")
	if i < 0 {
		return dest, 0
	}
	p, _ := strconv.Atoi(dest[i+1:])
	return strings.Trim(dest[:i], "[]"), p
}

func (s *Server) listInstances(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var insts []Instance
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if insts, err = listEnv[Instance](tx, kindInstance, c.env); err != nil {
			return err
		}
		rset, err := tx.Revocations(c.env)
		epoch = rset.Epoch
		return err
	})
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := []map[string]any{}
	for _, i := range insts {
		health := "healthy"
		switch {
		case now.Sub(i.LastSeen) > s.Config.LeaseTTL:
			health = "silent"
		case skewed(i.ClockSkew):
			health = "clock-skew"
		case i.RevocationEpoch < epoch:
			health = "revocations-behind"
		case i.Ack != nil && i.Ack.Status == "rejected":
			health = "bundle-rejected"
		case i.Issued != nil && i.Revision < i.Issued.Revision:
			health = "pending"
		}
		out = append(out, map[string]any{
			"name": i.Name, "kind": i.Kind, "site": i.Site, "version": i.Version, "identity": i.Identity, "lastSeen": i.LastSeen, "firstSeen": i.FirstSeen,
			"revision": i.Revision, "bundleHash": i.BundleHash, "revocationEpoch": i.RevocationEpoch, "issued": i.Issued, "ack": i.Ack, "active": i.Active,
			"eventsAcked": i.Events.Contiguous, "eventGaps": i.EventGaps, "health": health, "clockSkewSeconds": i.ClockSkew, "hasInventory": len(i.Inventory) > 0,
			"answers": i.Answers.Counts.Total(), "answersFailed": i.Answers.Failed, "answerP99Ms": float64(i.Answers.Counts.Quantile(0.99)) / float64(time.Millisecond),
			"decisions": i.Latency.Total(), "decisionP99Ms": float64(i.Latency.Quantile(0.99)) / float64(time.Millisecond),
		})
	}
	sort.Slice(out, func(a, b int) bool { return out[a]["name"].(string) < out[b]["name"].(string) })
	return ok(map[string]any{"environment": c.env, "revocationEpoch": epoch, "instances": out})
}
