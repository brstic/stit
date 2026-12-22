package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

// exposureInput gathers policy, evidence, findings and inventory coverage.
func (s *Server) exposureInput(tx store.Tx, env string, res *compile.Result, number int64) (exposure.Input, error) {
	in := exposure.Input{Set: res.Set, Revision: number, PolicyHash: res.Hash, Now: s.now(), InventoriedSites: map[string]bool{}}
	evs, err := listEnv[evidenceDoc](tx, kindEvidence, env)
	if err != nil {
		return in, err
	}
	for _, e := range evs {
		in.Evidence = append(in.Evidence, e.Evidence)
	}
	if in.Findings, err = s.findings(tx, env, res); err != nil {
		return in, err
	}
	insts, err := listEnv[Instance](tx, kindInstance, env)
	if err != nil {
		return in, err
	}
	for _, i := range insts {
		if i.Kind == identity.RoleAgent && len(i.Inventory) > 0 && in.Now.Sub(i.LastSeen) < 24*time.Hour {
			in.InventoriedSites[i.Site] = true
		}
	}
	return in, nil
}

type serviceView struct {
	Name           string            `json:"name"`
	Kind           string            `json:"kind"` // service or workload
	Site           string            `json:"site"`
	Owner          string            `json:"owner"`
	Protocol       string            `json:"protocol,omitempty"`
	Exposure       string            `json:"exposure,omitempty"`
	Classification string            `json:"classification,omitempty"`
	Critical       bool              `json:"critical,omitempty"`
	Workload       string            `json:"workload,omitempty"`
	Coverage       exposure.Coverage `json:"coverage"`
	Worst          string            `json:"worst"`
	WorstSeverity  string            `json:"worstSeverity,omitempty"`
	Unknown        int               `json:"unknown"`
	Findings       int               `json:"findings"`
	Frozen         bool              `json:"frozen,omitempty"`
}

func (s *Server) serviceViews(tx store.Tx, env string) ([]serviceView, *compile.Result, *store.Revision, error) {
	_, res, rev, err := s.stable(tx, tx.Tenant(), env)
	if err != nil || res == nil {
		return nil, nil, nil, err
	}
	in, err := s.exposureInput(tx, env, res, rev.Number)
	if err != nil {
		return nil, nil, nil, err
	}
	var out []serviceView
	for _, name := range res.Set.ServiceNames() {
		svc := res.Set.Services[name]
		rep, err := exposure.Compute(in, name, exposure.ScenarioProcessTakeover, "")
		if err != nil {
			return nil, nil, nil, err
		}
		v := serviceView{Name: name, Kind: "service", Site: svc.Spec.Site, Owner: svc.Spec.Owner, Protocol: svc.Spec.Protocol, Exposure: svc.Spec.Exposure,
			Classification: svc.Spec.Classification, Critical: svc.Spec.Critical, Workload: svc.Spec.Workload, Coverage: rep.Coverage, Worst: rep.Worst, Unknown: len(rep.Unknown)}
		for _, p := range rep.Paths {
			if p.Confirmed {
				v.WorstSeverity = p.Severity
				break
			}
		}
		for _, f := range in.Findings {
			if f.Subject == name || (svc.Spec.Workload != "" && f.Subject == svc.Spec.Workload) {
				v.Findings++
			}
		}
		var fz map[string]any
		if _, err := tx.GetDoc(kindFrozen, envID(env, name), &fz); err == nil {
			v.Frozen = true
		}
		out = append(out, v)
	}
	return out, res, rev, nil
}

// listServices is the inventory with protection level and evidence age.
func (s *Server) listServices(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var views []serviceView
	var rev *store.Revision
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		views, _, rev, err = s.serviceViews(tx, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	q := c.r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out := []serviceView{}
	next := ""
	for _, v := range views {
		if site := q.Get("site"); site != "" && v.Site != site {
			continue
		}
		if cur := q.Get("cursor"); cur != "" && v.Name <= cur {
			continue
		}
		if len(out) == limit {
			next = out[len(out)-1].Name
			break
		}
		out = append(out, v)
	}
	body := map[string]any{"environment": c.env, "services": out}
	if rev != nil {
		body["revision"] = rev.Number
	}
	if next != "" {
		body["next"] = next
	}
	return ok(body)
}

// exposureOf answers: what can an attacker still do after taking over exactly
// this service, in this version of the system?
func (s *Server) exposureOf(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	q := c.r.URL.Query()
	var rep *exposure.Report
	err := s.tx(c, func(tx store.Tx) error {
		var res *compile.Result
		var number int64
		if n := atoi64(q.Get("revision")); n > 0 {
			rev, err := tx.GetRevisionNumber(c.env, n)
			if err != nil {
				return err
			}
			if res, err = s.engines.get(c.p.Tenant, c.env, rev); err != nil {
				return err
			}
			number = rev.Number
		} else {
			_, r, rev, err := s.stable(tx, c.p.Tenant, c.env)
			if err != nil {
				return err
			}
			if r == nil {
				return errNotFound
			}
			res, number = r, rev.Number
		}
		in, err := s.exposureInput(tx, c.env, res, number)
		if err != nil {
			return err
		}
		rep, err = exposure.Compute(in, c.r.PathValue("service"), q.Get("scenario"), q.Get("principal"))
		if err != nil {
			return errNotFound
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(rep)
}

// overview is the home screen: coverage, the largest remaining risks and the
// single most useful next step.
func (s *Server) overview(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	s.Tick(c.r.Context(), c.p.Tenant, c.env)
	body := map[string]any{"environment": c.env}
	err := s.tx(c, func(tx store.Tx) error {
		views, _, rev, err := s.serviceViews(tx, c.env)
		if err != nil {
			return err
		}
		levels := [5]int{}
		type risk struct {
			Service  string `json:"service"`
			Severity string `json:"severity"`
			Worst    string `json:"worst"`
			Level    int    `json:"level"`
		}
		risks := []risk{}
		rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
		unknown, findings := 0, 0
		for _, v := range views {
			levels[v.Coverage.Level]++
			unknown += v.Unknown
			findings += v.Findings
			if v.WorstSeverity != "" {
				risks = append(risks, risk{v.Name, v.WorstSeverity, v.Worst, v.Coverage.Level})
			}
		}
		sort.SliceStable(risks, func(i, j int) bool { return rank[risks[i].Severity] > rank[risks[j].Severity] })
		if len(risks) > 5 {
			risks = risks[:5]
		}
		ro, _, err := loadRollout(tx, c.env)
		if err != nil {
			return err
		}
		insts, err := listEnv[Instance](tx, kindInstance, c.env)
		if err != nil {
			return err
		}
		sessions, err := listEnv[Session](tx, kindSession, c.env)
		if err != nil {
			return err
		}
		incidents, err := listEnv[Incident](tx, kindIncident, c.env)
		if err != nil {
			return err
		}
		rset, err := tx.Revocations(c.env)
		if err != nil {
			return err
		}
		now := s.now()
		silent, behind, active, openInc := 0, 0, 0, 0
		for _, i := range insts {
			if now.Sub(i.LastSeen) > s.Config.LeaseTTL {
				silent++
			} else if i.RevocationEpoch < rset.Epoch {
				behind++
			}
		}
		for _, x := range sessions {
			if x.State(now) == "active" {
				active++
			}
		}
		for _, x := range incidents {
			if x.ClosedAt == nil {
				openInc++
			}
		}
		// The next step is the cheapest action that raises the lowest level.
		next := "Every inventoried service has a proven level; schedule the next recovery check."
		switch {
		case rev == nil:
			next = "Propose the first policy: describe the services, owners and dependencies, then run a simulation."
		case len(insts) == 0:
			next = "Run an agent in read-only mode at the first site so the inventory and network paths get verified."
		case findings > 0:
			next = "Close the direct network paths in the findings: a service should listen only where the connector reaches it."
		case levels[0] > 0:
			next = "Raise the services at level 0: prove the direct path is closed (IPv4, IPv6 and private segment) and grant access by identity."
		case levels[1] > 0:
			next = "Turn on contained execution for the processes behind level 1 services and run the isolation probes."
		case levels[2] > 0:
			next = "Move long-lived secrets and direct database access out of the application into the operations broker."
		case levels[3] > 0:
			next = "Schedule a recovery test and an independent review for level 3 services."
		}
		body["levels"] = levels
		body["services"] = len(views)
		body["risks"] = risks
		body["unknown"] = unknown
		body["findings"] = findings
		body["nextStep"] = next
		body["rollout"] = ro
		body["instances"] = map[string]int{"total": len(insts), "silent": silent, "revocationsBehind": behind}
		body["activeSessions"] = active
		body["openIncidents"] = openInc
		body["revocationEpoch"] = rset.Epoch
		if rev != nil {
			body["revision"] = rev.Number
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(body)
}

// ---- findings and evidence -------------------------------------------------

func (s *Server) listFindings(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var out []exposure.Finding
	err := s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil {
			return err
		}
		out, err = s.findings(tx, c.env, res)
		return err
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []exposure.Finding{}
	}
	return ok(map[string]any{"environment": c.env, "findings": out})
}

func (s *Server) listEvidence(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var out []evidenceDoc
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		out, err = listEnv[evidenceDoc](tx, kindEvidence, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []evidenceDoc{}
	}
	return ok(map[string]any{"environment": c.env, "evidence": out})
}

// submitEvidence records proof collected by people or by a test run: a
// recovery test, an independent review, or a reachability probe from another
// segment. The record is pinned to the current policy, image and network
// layout and expires.
func (s *Server) submitEvidence(c *reqCtx) (*response, error) {
	var b struct {
		Environment string          `json:"environment"`
		Subject     string          `json:"subject"`
		Claim       string          `json:"claim"`
		Passed      bool            `json:"passed"`
		Reference   string          `json:"reference"`
		Detail      string          `json:"detail"`
		ValidDays   int             `json:"validDays"`
		Results     json.RawMessage `json:"results"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	switch {
	case b.Claim == exposure.ClaimIndependentReview:
		err = s.privileged(c, authn.RoleSecurityReviewer)
	case b.Claim == exposure.ClaimRecoveryTest, strings.HasPrefix(b.Claim, "path-closed:"):
		err = c.need(authn.RoleOperator)
	default:
		err = fail(http.StatusBadRequest, "unknown_claim", "this kind of evidence cannot be submitted")
	}
	if err != nil {
		return nil, err
	}
	if b.ValidDays <= 0 || b.ValidDays > 90 {
		b.ValidDays = 30
	}
	var doc evidenceDoc
	err = s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, env)
		if err != nil {
			return err
		}
		if res == nil {
			return errNotFound
		}
		svc, isSvc := res.Set.Services[b.Subject]
		_, isWl := res.Set.Workloads[b.Subject]
		if !isSvc && !isWl {
			return errNotFound
		}
		now := s.now()
		doc = evidenceDoc{Evidence: exposure.Evidence{Subject: b.Subject, Claim: b.Claim, Passed: b.Passed, Active: true, PolicyHash: res.Hash, Source: "submitted:" + c.p.Subject,
			Reference: b.Reference, CollectedAt: now, ExpiresAt: now.Add(time.Duration(b.ValidDays) * 24 * time.Hour), Detail: b.Detail},
			ID: "ev-" + grant.NewID()[:16], By: c.p.Subject, Results: b.Results}
		if isSvc {
			doc.Network = exposure.NetworkFingerprint(svc)
			if w := res.Set.Workloads[svc.Spec.Workload]; w != nil && b.Claim == exposure.ClaimIndependentReview {
				doc.ImageDigest = w.Spec.ImageDigest
				if w.Spec.Owner == c.p.Subject || svc.Spec.Owner == c.p.Subject {
					return fail(http.StatusForbidden, "self_review", "the owner of a service cannot be its independent reviewer")
				}
			}
		}
		if _, err := tx.PutDoc(kindEvidence, envID(env, doc.ID), doc, store.MustCreate); err != nil {
			return err
		}
		outcome := "ok"
		if !b.Passed {
			outcome = "deny"
		}
		return tx.AppendAudit(c.audit("evidence.submit", "service/"+b.Subject, outcome, "", map[string]any{"claim": b.Claim, "reference": b.Reference, "id": doc.ID}))
	})
	if err != nil {
		return nil, err
	}
	return created(doc)
}

// ---- incidents -------------------------------------------------------------

func (s *Server) openIncident(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	var b struct {
		Title    string `json:"title"`
		Service  string `json:"service"`
		Severity string `json:"severity"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	if b.Title == "" {
		return nil, fail(http.StatusBadRequest, "title_required", "an incident needs a title")
	}
	if b.Severity == "" {
		b.Severity = "high"
	}
	inc := Incident{ID: "inc-" + grant.NewID()[:12], Title: b.Title, Service: b.Service, Severity: b.Severity, OpenedBy: c.p.Subject, OpenedAt: s.now()}
	err := s.tx(c, func(tx store.Tx) error {
		if _, err := tx.PutDoc(kindIncident, envID(c.env, inc.ID), inc, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("incident.open", "incident/"+inc.ID, "ok", "", inc))
	})
	if err != nil {
		return nil, err
	}
	return created(inc)
}

func (s *Server) listIncidents(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var out []Incident
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		out, err = listEnv[Incident](tx, kindIncident, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedAt.After(out[j].OpenedAt) })
	if out == nil {
		out = []Incident{}
	}
	return ok(map[string]any{"environment": c.env, "incidents": out})
}

// getIncident returns the incident with its timeline, assembled from the
// audit trail: what was contained, by whom, and what confirmed it.
func (s *Server) getIncident(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	var inc Incident
	timeline := []store.AuditEvent{}
	var frozen bool
	err := s.tx(c, func(tx store.Tx) error {
		if _, err := tx.GetDoc(kindIncident, envID(c.env, id), &inc); err != nil {
			return err
		}
		evs, err := tx.ListAudit(store.AuditQuery{From: inc.OpenedAt.Add(-time.Minute), Limit: 20000})
		if err != nil {
			return err
		}
		for _, e := range evs {
			if e.Resource == "incident/"+id || strings.Contains(string(e.Detail), `"incident":"`+id+`"`) {
				timeline = append(timeline, redact(e, false))
			}
		}
		if inc.Service != "" {
			var fz map[string]any
			if _, err := tx.GetDoc(kindFrozen, envID(c.env, inc.Service), &fz); err == nil {
				frozen = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"incident": inc, "timeline": timeline, "serviceFrozen": frozen})
}

// contain ends the sessions to a service and, with freeze, keeps new ones from
// starting.
func (s *Server) contain(tx store.Tx, env, service, incident, by, reason string, freeze bool) (ended []string, epoch int64, err error) {
	now := s.now()
	if freeze {
		if _, err := tx.PutDoc(kindFrozen, envID(env, service), map[string]any{"incident": incident, "by": by, "at": now}, store.AnyVersion); err != nil {
			return nil, 0, err
		}
	}
	sessions, err := listEnv[Session](tx, kindSession, env)
	if err != nil {
		return nil, 0, err
	}
	for _, x := range sessions {
		if x.Service != service || x.State(now) != "active" {
			continue
		}
		var cur Session
		ver, err := tx.GetDoc(kindSession, envID(env, x.ID), &cur)
		if err != nil {
			return nil, 0, err
		}
		cur.RevokedAt, cur.RevokedBy, cur.Reason, cur.Incident = &now, by, reason, incident
		if _, err := tx.PutDoc(kindSession, envID(env, x.ID), cur, ver); err != nil {
			return nil, 0, err
		}
		ended = append(ended, x.ID)
	}
	if len(ended) > 0 {
		epoch, err = s.revoke(tx, env, revocation.Set{Sessions: ended})
	}
	return ended, epoch, err
}

// containIncident applies a containment action. Freezing a service stops new
// sessions and ends the existing ones; it does not change policy and is
// undone with the matching unfreeze.
func (s *Server) containIncident(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b struct {
		Action  string `json:"action"`
		Service string `json:"service"`
		Reason  string `json:"reason"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	var ended []string
	var epoch int64
	err := s.tx(c, func(tx store.Tx) error {
		ended = nil
		var inc Incident
		if _, err := tx.GetDoc(kindIncident, envID(c.env, id), &inc); err != nil {
			return err
		}
		if b.Service == "" {
			b.Service = inc.Service
		}
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil {
			return err
		}
		if res == nil || res.Set.Services[b.Service] == nil {
			return errNotFound
		}
		switch b.Action {
		case "freeze-service":
			fallthrough
		case "end-sessions":
			if ended, epoch, err = s.contain(tx, c.env, b.Service, id, c.p.Subject, b.Reason, b.Action == "freeze-service"); err != nil {
				return err
			}
		case "unfreeze-service":
			if err := tx.DeleteDoc(kindFrozen, envID(c.env, b.Service)); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		default:
			return fail(http.StatusBadRequest, "unknown_action", "containment actions are freeze-service, end-sessions and unfreeze-service")
		}
		return tx.AppendAudit(c.audit("incident.contain", "incident/"+id, "ok", b.Reason, map[string]any{"incident": id, "action": b.Action, "service": b.Service, "ended": ended, "epoch": epoch}))
	})
	if err != nil {
		return nil, err
	}
	s.wake(c.p.Tenant + "/" + c.env)
	return accepted(map[string]any{"incident": id, "action": b.Action, "service": b.Service, "endedSessions": ended, "epoch": epoch})
}

func (s *Server) closeIncident(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	var b struct {
		Summary   string   `json:"summary"`
		Recovered []string `json:"recovered"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	var inc Incident
	err := s.tx(c, func(tx store.Tx) error {
		ver, err := tx.GetDoc(kindIncident, envID(c.env, c.r.PathValue("id")), &inc)
		if err != nil {
			return err
		}
		now := s.now()
		inc.ClosedAt, inc.ClosedBy, inc.Summary, inc.Recovered = &now, c.p.Subject, b.Summary, b.Recovered
		if _, err := tx.PutDoc(kindIncident, envID(c.env, inc.ID), inc, ver); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("incident.close", "incident/"+inc.ID, "ok", "", map[string]any{"incident": inc.ID, "summary": b.Summary, "recovered": b.Recovered}))
	})
	if err != nil {
		return nil, err
	}
	return ok(inc)
}

// ---- audit -----------------------------------------------------------------

var redactedKeys = map[string]bool{"token": true, "subjectToken": true, "proof": true, "authorization": true, "password": true, "secret": true, "jwk": true}

func redactValue(v any, strict bool) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			lk := strings.ToLower(k)
			if redactedKeys[k] || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
				t[k] = "[redacted]"
				continue
			}
			if strict && (k == "client" || k == "device" || k == "ip") {
				t[k] = "[redacted]"
				continue
			}
			t[k] = redactValue(x, strict)
		}
	case []any:
		for i := range t {
			t[i] = redactValue(t[i], strict)
		}
	}
	return v
}

// redact removes anything that could be a credential from an event's detail.
// With strict set (auditors) device and client identifiers go too.
func redact(e store.AuditEvent, strict bool) store.AuditEvent {
	if len(e.Detail) == 0 {
		return e
	}
	var v any
	if json.Unmarshal(e.Detail, &v) != nil {
		e.Detail = nil
		return e
	}
	e.Detail, _ = json.Marshal(redactValue(v, strict))
	return e
}

func (s *Server) listAudit(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleAuditor, authn.RoleSecurityReviewer, authn.RoleOperator); err != nil {
		return nil, err
	}
	q := c.r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	aq := store.AuditQuery{AfterSeq: atoi64(q.Get("after")), BeforeSeq: atoi64(q.Get("before")), Limit: limit + 1, Action: q.Get("action"), ActionPrefix: q.Get("actionPrefix"),
		Actor: q.Get("actor"), Resource: q.Get("resource"), Outcome: q.Get("outcome"), Source: q.Get("source"), Descending: q.Get("order") != "asc"}
	if v := q.Get("from"); v != "" {
		aq.From, _ = time.Parse(time.RFC3339, v)
	}
	if v := q.Get("to"); v != "" {
		aq.To, _ = time.Parse(time.RFC3339, v)
	}
	var evs []store.AuditEvent
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		evs, err = tx.ListAudit(aq)
		return err
	})
	if err != nil {
		return nil, err
	}
	body := map[string]any{}
	if len(evs) > limit {
		evs = evs[:limit]
		body["next"] = evs[len(evs)-1].Seq
	}
	strict := !c.p.HasRole(authn.RoleOperator) && !c.p.HasRole(authn.RoleSecurityReviewer)
	out := make([]store.AuditEvent, 0, len(evs))
	for _, e := range evs {
		out = append(out, redact(e, strict))
	}
	body["events"] = out
	return ok(body)
}

// verifyAudit checks the whole trail of the organisation against itself and
// against the checkpoints kept outside the database.
func (s *Server) verifyAudit(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleAuditor, authn.RoleSecurityReviewer, authn.RoleOperator); err != nil {
		return nil, err
	}
	var evs []store.AuditEvent
	var through int64
	var boundary string
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if through, boundary, err = tx.AuditRetention(); err != nil {
			return err
		}
		evs, err = tx.ListAudit(store.AuditQuery{})
		return err
	})
	if err != nil {
		return nil, err
	}
	var cps [][]byte
	anchored := s.Anchor != nil && s.Keys.Audit != nil
	if anchored {
		if cps, err = s.Anchor.List(c.r.Context(), c.p.Tenant); err != nil {
			return nil, fail(http.StatusServiceUnavailable, "anchor_unavailable", "the independent checkpoint store cannot be read")
		}
	}
	var root dsse.TrustRoot
	if s.Keys.Audit != nil {
		root = dsse.TrustRoot{Keys: map[string]ed25519.PublicKey{s.Keys.Audit.ID: s.Keys.Audit.Public()}, Threshold: 1}
		maps.Copy(root.Keys, s.Keys.FormerAudit)
	}
	res := audit.VerifyFrom(evs, cps, root, c.p.Tenant, through, boundary)
	return ok(map[string]any{"result": res, "anchored": anchored})
}

func (s *Server) checkpointAudit(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleOperator, authn.RoleAuditor); err != nil {
		return nil, err
	}
	cp, err := s.Checkpoint(c.r.Context(), c.p.Tenant)
	if err != nil {
		return nil, fail(http.StatusServiceUnavailable, "anchor_unavailable", "the checkpoint could not be anchored")
	}
	return ok(map[string]any{"checkpoint": cp})
}

// MinAuditRetention is the shortest retention STIT accepts; the database
// enforces it too.
const MinAuditRetention = 30 * 24 * time.Hour

// PruneAudit deletes an organisation's audit events older than keep, up to
// the newest anchored checkpoint among them, so that verification can start
// at that checkpoint. With an export to a SIEM, events it has not taken stay.
// It returns how many events were deleted.
func (s *Server) PruneAudit(ctx context.Context, tenant string, keep time.Duration) (int, error) {
	if keep < MinAuditRetention {
		return 0, fmt.Errorf("control: audit retention below %v", MinAuditRetention)
	}
	if s.Anchor == nil || s.Keys.Audit == nil {
		return 0, errors.New("control: retention needs an audit anchor: without one nothing could vouch for the deleted part")
	}
	cps, err := s.Anchor.List(ctx, tenant)
	if err != nil {
		return 0, err
	}
	root := dsse.TrustRoot{Keys: map[string]ed25519.PublicKey{s.Keys.Audit.ID: s.Keys.Audit.Public()}, Threshold: 1}
	cutoff := s.now().Add(-keep)
	deleted := 0
	err = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		done, _, err := tx.AuditRetention()
		if err != nil {
			return err
		}
		exported, _, err := audit.Exported(tx)
		if err != nil {
			return err
		}
		for i := len(cps) - 1; i >= 0; i-- {
			cp, err := audit.Open(cps[i], root)
			if err != nil || cp.Tenant != tenant || cp.Seq <= done || s.Config.AuditExport && cp.Seq > exported.Through {
				continue
			}
			evs, err := tx.ListAudit(store.AuditQuery{AfterSeq: cp.Seq - 1, Limit: 1})
			if err != nil {
				return err
			}
			if len(evs) != 1 || evs[0].Seq != cp.Seq || evs[0].Hash != cp.Hash || !evs[0].Time.Before(cutoff) {
				continue
			}
			if deleted, err = tx.PruneAudit(cp.Seq, cp.Hash, cutoff); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "retention", Action: "audit.pruned", Outcome: "ok",
				Detail: mustJSON(map[string]any{"through": cp.Seq, "hash": cp.Hash, "deleted": deleted, "olderThan": cutoff.UTC().Format(time.RFC3339)})})
		}
		return nil
	})
	return deleted, err
}

// Checkpoint anchors the head of an organisation's audit chain in the
// independent store.
func (s *Server) Checkpoint(ctx context.Context, tenant string) (*audit.Checkpoint, error) {
	if s.Anchor == nil || s.Keys.Audit == nil {
		return nil, errors.New("control: no audit anchor configured")
	}
	cp := &audit.Checkpointer{Store: s.Store, Anchor: s.Anchor, KeyID: s.Keys.Audit.ID, Key: s.Keys.Audit.Signer(), Clock: s.Clock}
	return cp.Run(ctx, tenant)
}
