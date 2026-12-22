package control

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brstic/stit/internal/anomaly"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/store"
)

const (
	kindRestriction  = "restriction"
	kindAnomalyRules = "anomaly-rules"
)

// detectors holds the anomaly detector of each environment and a short-lived
// copy of the restrictions in force.
//
// Counts, profiles, restrictions, rules and the state of learning live in
// the database, so every replica of the control plane counts the same
// events and applies the same reactions.
type detectors struct {
	mu     sync.Mutex
	m      map[string]*anomaly.Detector
	cache  map[string]restrictionCache
	loaded map[string]time.Time
}

const (
	kindAnomalyProposal = "anomaly-proposal"
	// rulesRefresh is how often a replica rereads the confirmed rules.
	rulesRefresh = 5 * time.Second
)

// storedRules reads the confirmed rule set of an environment (nil: none
// stored, the defaults apply).
func (s *Server) storedRules(ctx context.Context, tenant, env string) []anomaly.Rule {
	var rules []anomaly.Rule
	_ = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		var saved struct {
			Rules []anomaly.Rule `json:"rules"`
		}
		if _, err := tx.GetDoc(kindAnomalyRules, envID(env, "rules"), &saved); err == nil && len(saved.Rules) > 0 {
			rules = saved.Rules
		}
		return nil
	})
	return rules
}

type restrictionCache struct {
	at      time.Time
	list    []anomaly.Restriction
	loading bool
}

const restrictionCacheTTL = 2 * time.Second

func (s *Server) detector(ctx context.Context, tenant, env string) *anomaly.Detector {
	key := tenant + "/" + env
	s.anomalies.mu.Lock()
	d := s.anomalies.m[key]
	stale := d != nil && time.Since(s.anomalies.loaded[key]) > rulesRefresh
	if stale {
		s.anomalies.loaded[key] = time.Now()
	}
	s.anomalies.mu.Unlock()
	if d != nil {
		if stale {
			// A rule set confirmed through another replica.
			if rules := s.storedRules(ctx, tenant, env); rules != nil {
				if err := d.SetRules(rules); err != nil {
					s.Log.Error("stored anomaly rules are invalid; keeping the current ones", "error", err)
				}
			}
		}
		return d
	}
	rules := s.storedRules(ctx, tenant, env)
	if rules == nil {
		rules = anomaly.DefaultRules()
	}
	d, err := anomaly.New(rules, nil)
	if err != nil {
		s.Log.Error("stored anomaly rules are invalid; using the defaults", "error", err)
		d, _ = anomaly.New(anomaly.DefaultRules(), nil)
	}
	// Counts, profiles and the state of learning live in the store, so
	// that every replica sees what all of them saw.
	d.WithShared(&sharedAnomaly{st: s.Store, tenant: tenant, env: env})
	s.anomalies.mu.Lock()
	defer s.anomalies.mu.Unlock()
	if cur := s.anomalies.m[key]; cur != nil {
		return cur
	}
	if s.anomalies.m == nil {
		s.anomalies.m = map[string]*anomaly.Detector{}
		s.anomalies.loaded = map[string]time.Time{}
	}
	s.anomalies.m[key] = d
	s.anomalies.loaded[key] = time.Now()
	return d
}

// maxMeasure bounds what one event can add to a count.
const maxMeasure = 1 << 20

type measure struct {
	scope       anomaly.Scope
	key, metric string
}

// measures are the counts of one report, added up so that a report costs one
// step per identity and not one per event.
type measures map[measure]int64

func (m measures) add(scope anomaly.Scope, key, metric string, n int64) {
	if key != "" && n > 0 {
		m[measure{scope, key, metric}] += n
	}
}

func (m measures) sorted() []measure {
	return slices.SortedFunc(maps.Keys(m), func(a, b measure) int {
		return cmp.Or(cmp.Compare(a.scope, b.scope), cmp.Compare(a.key, b.key), cmp.Compare(a.metric, b.metric))
	})
}

// observe feeds one count to the detector and carries out what it found: the
// restriction is stored together with its record, or not at all.
func (s *Server) observe(ctx context.Context, tenant, env string, scope anomaly.Scope, key, metric string, n int64) {
	if key == "" || s.Config.AnomalyOff {
		return
	}
	now := s.now()
	for _, f := range s.detector(ctx, tenant, env).Observe(now, scope, key, metric, n) {
		f := f
		err := s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
			outcome := "ok"
			if f.Restriction != nil {
				outcome = "deny"
				if _, err := tx.PutDoc(kindRestriction, f.Restriction.ID, f.Restriction, store.MustCreate); err != nil && !errors.Is(err, store.ErrConflict) {
					return err
				}
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "anomaly", Action: "anomaly.finding", Resource: string(f.Scope) + "/" + f.Key, Outcome: outcome, Reason: f.Rule,
				Detail: mustJSON(map[string]any{"environment": env, "finding": f})})
		})
		if err != nil {
			s.Log.Error("anomaly finding not recorded; the restriction is not applied", "finding", f.ID, "error", err)
			continue
		}
		s.count("anomaly:" + f.Rule)
		s.loadRestrictions(ctx, tenant)
	}
}

// loadRestrictions reads the restrictions of an organisation from the
// database into the cache. It must not be called inside a store transaction.
func (s *Server) loadRestrictions(ctx context.Context, tenant string) []anomaly.Restriction {
	var list []anomaly.Restriction
	err := s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		list = list[:0]
		after := ""
		for {
			docs, err := tx.ListDocs(kindRestriction, after, 500)
			if err != nil {
				return err
			}
			for _, d := range docs {
				var r anomaly.Restriction
				if err := json.Unmarshal(d.Body, &r); err != nil {
					return err
				}
				list = append(list, r)
			}
			if len(docs) < 500 {
				return nil
			}
			after = docs[len(docs)-1].ID
		}
	})
	s.anomalies.mu.Lock()
	defer s.anomalies.mu.Unlock()
	if s.anomalies.cache == nil {
		s.anomalies.cache = map[string]restrictionCache{}
	}
	if err != nil {
		// The last known list stays in force; the budget ledger is the same
		// store and refuses on its own if it is really gone.
		c := s.anomalies.cache[tenant]
		c.at, c.loading = time.Now(), false
		s.anomalies.cache[tenant] = c
		return c.list
	}
	s.anomalies.cache[tenant] = restrictionCache{at: time.Now(), list: list}
	return list
}

// cachedRestrictions is what the budget ledger consults. It is called from
// inside decisions, which run inside store transactions, so it never touches
// the store itself: a stale copy is refreshed in the background. A
// restriction made by this replica is in the copy at once; one made by
// another replica follows within restrictionCacheTTL.
func (s *Server) cachedRestrictions(tenant string) []anomaly.Restriction {
	s.anomalies.mu.Lock()
	if s.anomalies.cache == nil {
		s.anomalies.cache = map[string]restrictionCache{}
	}
	c := s.anomalies.cache[tenant]
	stale := time.Since(c.at) >= restrictionCacheTTL && !c.loading
	if stale {
		c.loading = true
		s.anomalies.cache[tenant] = c
	}
	s.anomalies.mu.Unlock()
	if stale {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			s.loadRestrictions(ctx, tenant)
		}()
	}
	return c.list
}

func (s *Server) restrictionOf(now time.Time, tenant string, scope anomaly.Scope, key string) (anomaly.Restriction, bool) {
	var best anomaly.Restriction
	found := false
	for _, r := range s.cachedRestrictions(tenant) {
		if r.Scope == scope && r.Key == key && r.Active(now) && (!found || r.Percent < best.Percent) {
			best, found = r, true
		}
	}
	return best, found
}

// ledger is the budget ledger the decision engines charge: the consistent
// store, seen through the restrictions in force.
func (s *Server) ledger() budget.Ledger {
	return anomaly.Limiter{Ledger: s.Store, Lookup: s.restrictionOf}
}

// ---- API -------------------------------------------------------------------

func (s *Server) getAnomalies(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	d := s.detector(c.r.Context(), c.p.Tenant, c.env)
	now := s.now()
	proposals, findings := []anomaly.Proposal{}, []anomaly.Finding{}
	if err := s.tx(c, func(tx store.Tx) error {
		all, err := listEnv[anomaly.Proposal](tx, kindAnomalyProposal, c.env)
		if err != nil {
			return err
		}
		proposals = append(proposals, all...)
		// From the trail: it has what every replica found.
		evs, err := tx.ListAudit(store.AuditQuery{ActionPrefix: "anomaly.finding", Limit: 500, Descending: true})
		if err != nil {
			return err
		}
		for _, e := range evs {
			var d struct {
				Environment string          `json:"environment"`
				Finding     anomaly.Finding `json:"finding"`
			}
			if json.Unmarshal(e.Detail, &d) == nil && d.Environment == c.env && len(findings) < 100 {
				findings = append(findings, d.Finding)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	active := []anomaly.Restriction{}
	for _, r := range s.loadRestrictions(c.r.Context(), c.p.Tenant) {
		if r.Active(now) {
			active = append(active, r)
		}
	}
	return ok(map[string]any{
		"incident": d.Incident(), "findings": findings, "restrictions": active, "rules": d.Rules(), "proposals": proposals,
		"limits": map[string]any{"maxRestrictionSeconds": int(anomaly.MaxRestriction / time.Second), "minPercent": anomaly.MinPercent, "automaticScopes": []anomaly.Scope{anomaly.Identity, anomaly.Process}},
	})
}

type anomalyBody struct {
	Reason string         `json:"reason"`
	Rules  []anomaly.Rule `json:"rules"`
}

func (c *reqCtx) reasoned() (*anomalyBody, error) {
	var b anomalyBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	if strings.TrimSpace(b.Reason) == "" {
		return nil, fail(http.StatusBadRequest, "reason_required", "a reason is required")
	}
	return &b, nil
}

// declareIncident stops learning by hand.
func (s *Server) declareIncident(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	b, err := c.reasoned()
	if err != nil {
		return nil, err
	}
	if err := s.tx(c, func(tx store.Tx) error {
		return tx.AppendAudit(c.audit("anomaly.incident", "environment/"+c.env, "ok", b.Reason, nil))
	}); err != nil {
		return nil, err
	}
	d := s.detector(c.r.Context(), c.p.Tenant, c.env)
	d.Freeze(s.now(), "declared by "+c.p.Subject)
	return ok(map[string]any{"incident": d.Incident()})
}

// resumeLearning is the confirmation the detector waits for after an
// incident.
func (s *Server) resumeLearning(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	b, err := c.reasoned()
	if err != nil {
		return nil, err
	}
	d := s.detector(c.r.Context(), c.p.Tenant, c.env)
	was := d.Incident()
	if err := s.tx(c, func(tx store.Tx) error {
		return tx.AppendAudit(c.audit("anomaly.learning_resumed", "environment/"+c.env, "ok", b.Reason, map[string]any{"since": was.Since, "finding": was.Finding}))
	}); err != nil {
		return nil, err
	}
	if err := d.Resume(s.now(), c.p.Subject); err != nil {
		return nil, err
	}
	return ok(map[string]any{"incident": d.Incident()})
}

func (s *Server) liftRestriction(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	b, err := c.reasoned()
	if err != nil {
		return nil, err
	}
	id := c.r.PathValue("id")
	var r anomaly.Restriction
	err = s.tx(c, func(tx store.Tx) error {
		ver, err := tx.GetDoc(kindRestriction, id, &r)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if r.LiftedBy != "" {
			return nil
		}
		r.LiftedBy = c.p.Subject
		if _, err := tx.PutDoc(kindRestriction, id, r, ver); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("anomaly.restriction_lifted", string(r.Scope)+"/"+r.Key, "ok", b.Reason, map[string]any{"restriction": r.ID, "rule": r.Rule}))
	})
	if err != nil {
		return nil, err
	}
	s.detector(c.r.Context(), c.p.Tenant, c.env).Lift(id, c.p.Subject)
	s.loadRestrictions(c.r.Context(), c.p.Tenant)
	return ok(r)
}

// proposeRules records a new rule set. It takes effect when someone else
// confirms it.
func (s *Server) proposeRules(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	b, err := c.reasoned()
	if err != nil {
		return nil, err
	}
	d := s.detector(c.r.Context(), c.p.Tenant, c.env)
	if d.Incident().Open {
		return nil, fail(http.StatusConflict, "incident_open", "rules do not change while an incident is open; confirm the end of the incident first")
	}
	p, err := d.Propose(s.now(), b.Rules, c.p.Subject, b.Reason)
	if err != nil {
		return nil, fail(http.StatusUnprocessableEntity, "rules_invalid", "%v", err)
	}
	if err := s.tx(c, func(tx store.Tx) error {
		// Stored, so that the second person can confirm on any replica.
		if _, err := tx.PutDoc(kindAnomalyProposal, envID(c.env, p.ID), p, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("anomaly.rules_proposed", "environment/"+c.env, "ok", b.Reason, map[string]any{"proposal": p.ID, "rules": p.Rules}))
	}); err != nil {
		return nil, err
	}
	return created(p)
}

func (s *Server) confirmRules(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	d := s.detector(c.r.Context(), c.p.Tenant, c.env)
	if d.Incident().Open {
		return nil, fail(http.StatusConflict, "incident_open", "rules do not change while an incident is open; confirm the end of the incident first")
	}
	id := c.r.PathValue("id")
	var pending *anomaly.Proposal
	if err := s.tx(c, func(tx store.Tx) error {
		var p anomaly.Proposal
		_, err := tx.GetDoc(kindAnomalyProposal, envID(c.env, id), &p)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err == nil {
			pending = &p
		}
		return err
	}); err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, errNotFound
	}
	if pending.ProposedBy == c.p.Subject {
		_ = s.tx(c, func(tx store.Tx) error {
			return tx.AppendAudit(c.audit("anomaly.rules_confirmed", "environment/"+c.env, "deny", "self_approval", map[string]any{"proposal": id}))
		})
		return nil, fail(http.StatusForbidden, "self_approval", "a rule change is confirmed by a second person")
	}
	// The record and the stored rules first; the rules in memory follow.
	err := s.tx(c, func(tx store.Tx) error {
		var cur map[string]any
		ver, err := tx.GetDoc(kindAnomalyRules, envID(c.env, "rules"), &cur)
		if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
		} else if err != nil {
			return err
		}
		if _, err := tx.PutDoc(kindAnomalyRules, envID(c.env, "rules"), map[string]any{"rules": pending.Rules, "proposedBy": pending.ProposedBy, "confirmedBy": c.p.Subject}, ver); err != nil {
			return err
		}
		if err := tx.DeleteDoc(kindAnomalyProposal, envID(c.env, id)); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("anomaly.rules_confirmed", "environment/"+c.env, "ok", pending.Reason, map[string]any{"proposal": id, "proposedBy": pending.ProposedBy, "rules": pending.Rules}))
	})
	if err != nil {
		return nil, err
	}
	if err := d.SetRules(pending.Rules); err != nil {
		return nil, err
	}
	return ok(map[string]any{"rules": d.Rules()})
}
