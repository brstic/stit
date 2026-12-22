package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/dsse"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/signer"
	"github.com/brstic/stit/internal/simulate"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/timing"
)

// engineFor builds a decision engine for a revision.
func (s *Server) engineFor(tenant, env string, rev *store.Revision) (*decision.Engine, *compile.Result, error) {
	res, err := s.engines.get(tenant, env, rev)
	if err != nil {
		return nil, nil, err
	}
	return &decision.Engine{Set: res.Set, Revision: rev.Number, Ledger: s.ledger(), Clock: s.now}, res, nil
}

// emptyEngine is the policy of an environment before its first release:
// nothing is allowed.
func (s *Server) emptyEngine(tenant, env string) *decision.Engine {
	set, _ := policy.Compile(tenant, env, &policy.Draft{})
	return &decision.Engine{Set: set, Ledger: s.ledger(), Clock: s.now}
}

// stable loads the released policy of an environment. Every decision asks for
// it, so the source, which can be a megabyte, is read from the database only
// when it was not compiled yet; the revision returned names the policy and
// carries neither source nor author.
func (s *Server) stable(tx store.Tx, tenant, env string) (*decision.Engine, *compile.Result, *store.Revision, error) {
	ro, _, err := loadRollout(tx, env)
	if err != nil {
		return nil, nil, nil, err
	}
	if ro.Stable == nil {
		return nil, nil, nil, nil
	}
	named := &store.Revision{Tenant: tenant, Environment: env, Number: ro.Stable.Number, Hash: ro.Stable.Hash}
	if s.engines.released(tenant, env, ro.Stable) == nil {
		rev, err := tx.GetRevisionNumber(env, ro.Stable.Number)
		if err != nil {
			return nil, nil, nil, err
		}
		if rev.Hash != ro.Stable.Hash {
			return nil, nil, nil, fmt.Errorf("revision %d of %s/%s is not the one that was released", rev.Number, tenant, env)
		}
		named.Source = rev.Source
	}
	e, res, err := s.engineFor(tenant, env, named)
	named.Source = ""
	return e, res, named, err
}

// ---- simulation ------------------------------------------------------------

type simulationBody struct {
	Environment  string            `json:"environment"`
	Revision     int64             `json:"revision"`
	Source       string            `json:"source"`
	SinceMinutes int               `json:"sinceMinutes"`
	Limit        int               `json:"limit"`
	Samples      []simulate.Sample `json:"samples"`
}

// recordedSamples reads the decisions recorded in the audit trail.
func recordedSamples(tx store.Tx, from time.Time, limit int) ([]simulate.Sample, error) {
	evs, err := tx.ListAudit(store.AuditQuery{ActionPrefix: "decision.", From: from, Limit: limit, Descending: true})
	if err != nil {
		return nil, err
	}
	out := make([]simulate.Sample, 0, len(evs))
	for _, e := range evs {
		var d struct {
			Sample *simulate.Sample `json:"sample"`
		}
		if json.Unmarshal(e.Detail, &d) == nil && d.Sample != nil {
			d.Sample.At = e.Time
			out = append(out, *d.Sample)
		}
	}
	return out, nil
}

func (s *Server) simulate(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var b simulationBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	if b.Limit <= 0 || b.Limit > 50000 {
		b.Limit = 5000
	}
	if b.SinceMinutes <= 0 {
		b.SinceMinutes = 7 * 24 * 60
	}
	var report *simulate.Report
	var candidateHash string
	err = s.tx(c, func(tx store.Tx) error {
		var cand *decision.Engine
		if b.Source != "" {
			res, cerr := compile.Tested(c.p.Tenant, env, []byte(b.Source))
			if cerr != nil {
				e := fail(http.StatusUnprocessableEntity, "policy_invalid", "the candidate has errors")
				e.Extra = map[string]any{"issues": issuesOrEmpty(res.Issues)}
				return e
			}
			cand, candidateHash = &decision.Engine{Set: res.Set, Clock: s.now}, res.Hash
		} else {
			rev, err := tx.GetRevisionNumber(env, b.Revision)
			if err != nil {
				return err
			}
			if cand, _, err = s.engineFor(c.p.Tenant, env, rev); err != nil {
				return err
			}
			candidateHash = rev.Hash
		}
		cur, _, _, err := s.stable(tx, c.p.Tenant, env)
		if err != nil {
			return err
		}
		if cur == nil {
			cur = s.emptyEngine(c.p.Tenant, env)
		}
		samples := b.Samples
		if len(samples) == 0 {
			if samples, err = recordedSamples(tx, s.now().Add(-time.Duration(b.SinceMinutes)*time.Minute), b.Limit); err != nil {
				return err
			}
		}
		var m Management
		if _, err := tx.GetDoc(kindManagement, env, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		report = simulate.Run(cur, cand, samples, m.Invariants)
		report.ExceedsLimits = simulate.CheckLimits(cand.Set, m.Limits)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"environment": env, "candidate": candidateHash, "report": report})
}

// ---- releases --------------------------------------------------------------

type releaseBody struct {
	Environment string `json:"environment"`
	Revision    int64  `json:"revision"`
	// Hash must match the revision: the operator releases what was reviewed.
	Hash string `json:"hash"`
	// ExpectedStable is the revision the operator believes is active
	// (0: nothing released yet). A mismatch means the picture is stale.
	ExpectedStable *int64 `json:"expectedStable"`
	Stages         []int  `json:"stages"`
	RollbackOf     int64  `json:"rollbackOf"`
	Note           string `json:"note"`
}

func (s *Server) createRelease(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b releaseBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	// Going back to a policy that was in force does not wait for a key.
	before := false
	if err := s.tx(c, func(tx store.Tx) error {
		before = false
		all, err := listEnv[Release](tx, kindRelease, env)
		for _, r := range all {
			before = before || r.State == StateCompleted && r.Policy.Number == b.Revision
		}
		return err
	}); err != nil {
		return nil, err
	}
	if !before {
		if err := s.spareKey(c); err != nil {
			return nil, err
		}
	}
	stages := b.Stages
	if len(stages) == 0 {
		stages = s.Config.Stages
	}
	for i, p := range stages {
		if p < 1 || p > 100 || (i > 0 && p <= stages[i-1]) {
			return nil, fail(http.StatusBadRequest, "invalid_stages", "stages must be increasing percentages ending at 100")
		}
	}
	if stages[len(stages)-1] != 100 {
		return nil, fail(http.StatusBadRequest, "invalid_stages", "the last stage must be 100")
	}
	var rel Release
	err = s.tx(c, func(tx store.Tx) error {
		rev, err := tx.GetRevisionNumber(env, b.Revision)
		if err != nil {
			return err
		}
		resource := "policy/" + env + "/" + strconv.FormatInt(rev.Number, 10)
		if b.Hash != "" && b.Hash != rev.Hash {
			return fail(http.StatusConflict, "hash_mismatch", "revision %d does not have that hash", rev.Number)
		}
		apps, err := tx.ListApprovals(env, rev.Hash)
		if err != nil {
			return err
		}
		independent := 0
		for _, a := range apps {
			if a.Approver != rev.Author {
				independent++
			}
		}
		if independent == 0 {
			return fail(http.StatusConflict, "approval_required", "the revision has no approval from somebody other than its author")
		}
		ro, ver, err := loadRollout(tx, env)
		if err != nil {
			return err
		}
		if ro.Candidate != nil {
			return fail(http.StatusConflict, "release_in_progress", "release %s is still rolling out", ro.ReleaseID)
		}
		current := int64(0)
		if ro.Stable != nil {
			current = ro.Stable.Number
		}
		if b.ExpectedStable != nil && *b.ExpectedStable != current {
			e := fail(http.StatusPreconditionFailed, "stale_revision", "the active revision is %d, not %d", current, *b.ExpectedStable)
			e.Extra = map[string]any{"active": current}
			return e
		}
		if ro.Stable != nil && ro.Stable.Hash == rev.Hash {
			return fail(http.StatusConflict, "already_active", "this revision is already active")
		}
		cand, _, err := s.engineFor(c.p.Tenant, env, rev)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, "policy_invalid", "the revision no longer compiles")
		}
		// A release that would lock the operators out is stopped here,
		// before any instance sees it.
		var m Management
		if _, err := tx.GetDoc(kindManagement, env, &m); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if broken := simulate.CheckInvariants(cand, m.Invariants); len(broken) > 0 {
			e := fail(http.StatusUnprocessableEntity, "release_breaks_management", "the revision removes access that is declared necessary to manage the system")
			e.Extra = map[string]any{"broken": broken}
			return e
		}
		if beyond := simulate.CheckLimits(cand.Set, m.Limits); len(beyond) > 0 {
			e := fail(http.StatusUnprocessableEntity, "release_exceeds_limits", "the revision gives rights that are declared off limits")
			e.Extra = map[string]any{"broken": beyond}
			return e
		}
		rel = Release{
			ID: "rel-" + grant.NewID()[:16], Environment: env, Policy: PolicyRef{Number: rev.Number, Hash: rev.Hash}, Previous: ro.Stable,
			RollbackOf: b.RollbackOf, State: StateRolling, Stages: stages, StageSince: s.now(), Note: b.Note, CreatedBy: c.p.Subject, CreatedAt: s.now(),
		}
		ro.Candidate, ro.ReleaseID = &rel.Policy, rel.ID
		if _, err := tx.PutDoc(kindRollout, env, ro, ver); err != nil {
			return err
		}
		if _, err := tx.PutDoc(kindRelease, envID(env, rel.ID), rel, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("release.start", resource, "ok", "", map[string]any{"release": rel.ID, "hash": rev.Hash, "stages": stages, "rollbackOf": b.RollbackOf, "note": b.Note}))
	})
	if err != nil {
		// A refused release is itself worth a record.
		var ae *apiError
		if errors.As(err, &ae) && (ae.Code == "release_breaks_management" || ae.Code == "release_exceeds_limits" || ae.Code == "approval_required") {
			s.tx(c, func(tx store.Tx) error {
				return tx.AppendAudit(c.audit("release.refuse", "policy/"+env+"/"+strconv.FormatInt(b.Revision, 10), "deny", ae.Code, ae.Extra))
			})
		}
		return nil, err
	}
	s.wake(c.p.Tenant + "/" + env)
	// With no instances there is nothing to wait for.
	s.Tick(c.r.Context(), c.p.Tenant, env)
	return accepted(rel)
}

type instanceStatus struct {
	Name     string     `json:"name"`
	Kind     string     `json:"kind"`
	Site     string     `json:"site,omitempty"`
	Targeted bool       `json:"targeted"`
	Status   string     `json:"status"` // confirmed, pending, rejected, silent, not-targeted
	Reason   string     `json:"reason,omitempty"`
	Policy   *PolicyRef `json:"policy,omitempty"`
	LastSeen time.Time  `json:"lastSeen"`
}

func (s *Server) releaseView(tx store.Tx, rel *Release) (map[string]any, error) {
	insts, err := listEnv[Instance](tx, kindInstance, rel.Environment)
	if err != nil {
		return nil, err
	}
	tg := targeted(insts, rel.Percent())
	now := s.now()
	statuses := []instanceStatus{}
	counts := map[string]int{}
	for _, i := range insts {
		st := instanceStatus{Name: i.Name, Kind: i.Kind, Site: i.Site, Targeted: tg[i.Name] || rel.State == StateCompleted, Policy: i.Active, LastSeen: i.LastSeen}
		switch {
		case i.Active != nil && i.Active.Hash == rel.Policy.Hash:
			st.Status = "confirmed"
		case i.Ack != nil && i.Ack.Status == "rejected" && i.Issued != nil && i.Issued.Policy.Hash == rel.Policy.Hash:
			st.Status, st.Reason = "rejected", string(i.Ack.Reason)
		case !st.Targeted:
			st.Status = "not-targeted"
		case now.Sub(i.LastSeen) > s.Config.SilenceHalt:
			st.Status = "silent"
		default:
			st.Status = "pending"
		}
		counts[st.Status]++
		statuses = append(statuses, st)
	}
	sort.Slice(statuses, func(a, b int) bool { return statuses[a].Name < statuses[b].Name })
	return map[string]any{"release": rel, "percent": rel.Percent(), "instances": statuses, "counts": counts}, nil
}

func (s *Server) getRelease(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	s.Tick(c.r.Context(), c.p.Tenant, c.env)
	var out map[string]any
	err := s.tx(c, func(tx store.Tx) error {
		var rel Release
		if _, err := tx.GetDoc(kindRelease, envID(c.env, c.r.PathValue("id")), &rel); err != nil {
			return err
		}
		var err error
		out, err = s.releaseView(tx, &rel)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(out)
}

func (s *Server) listReleases(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var rels []Release
	var ro *Rollout
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		if rels, err = listEnv[Release](tx, kindRelease, c.env); err != nil {
			return err
		}
		ro, _, err = loadRollout(tx, c.env)
		return err
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rels, func(i, j int) bool { return rels[i].CreatedAt.After(rels[j].CreatedAt) })
	if rels == nil {
		rels = []Release{}
	}
	return ok(map[string]any{"environment": c.env, "rollout": ro, "releases": rels})
}

func (s *Server) haltRelease(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleOperator); err != nil {
		return nil, err
	}
	var b struct {
		Reason string `json:"reason"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	var rel Release
	err := s.tx(c, func(tx store.Tx) error {
		ver, err := tx.GetDoc(kindRelease, envID(c.env, c.r.PathValue("id")), &rel)
		if err != nil {
			return err
		}
		if rel.State != StateRolling {
			return fail(http.StatusConflict, "release_not_rolling", "the release is %s", rel.State)
		}
		if err := s.halt(tx, &rel, ver, "halted by operator: "+b.Reason); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("release.halt", "release/"+rel.ID, "ok", b.Reason, nil))
	})
	if err != nil {
		return nil, err
	}
	s.wake(c.p.Tenant + "/" + c.env)
	return ok(rel)
}

// halt stops a rollout. Instances that received the candidate get the
// previous policy back as a new signed revision.
func (s *Server) halt(tx store.Tx, rel *Release, ver int64, reason string) error {
	now := s.now()
	rel.State, rel.Reason, rel.FinishedAt = StateHalted, reason, &now
	if _, err := tx.PutDoc(kindRelease, envID(rel.Environment, rel.ID), rel, ver); err != nil {
		return err
	}
	ro, rver, err := loadRollout(tx, rel.Environment)
	if err != nil {
		return err
	}
	ro.Candidate, ro.ReleaseID = nil, ""
	_, err = tx.PutDoc(kindRollout, rel.Environment, ro, rver)
	return err
}

// Tick advances or halts the rollout of an environment. It is called on
// every instance sync and periodically.
func (s *Server) Tick(ctx context.Context, tenant, env string) {
	// One call may complete several steps (for example every stage of a
	// release in an environment without instances).
	for i := 0; i < 8 && s.tick(ctx, tenant, env); i++ {
	}
}

func (s *Server) tick(ctx context.Context, tenant, env string) bool {
	changed := false
	err := s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		changed = false
		ro, rver, err := loadRollout(tx, env)
		if err != nil || ro.Candidate == nil {
			return err
		}
		var rel Release
		ver, err := tx.GetDoc(kindRelease, envID(env, ro.ReleaseID), &rel)
		if err != nil {
			return err
		}
		insts, err := listEnv[Instance](tx, kindInstance, env)
		if err != nil {
			return err
		}
		now := s.now()
		tg := targeted(insts, rel.Percent())
		confirmed := 0
		for _, i := range insts {
			gotCandidate := i.Issued != nil && i.Issued.Policy.Hash == rel.Policy.Hash
			if gotCandidate && i.Ack != nil && i.Ack.Status == "rejected" && i.Ack.Revision == i.Issued.Revision {
				changed = true
				if err := s.halt(tx, &rel, ver, "instance "+i.Name+" rejected the bundle: "+string(i.Ack.Reason)); err != nil {
					return err
				}
				return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.halt", Resource: "release/" + rel.ID, Outcome: "ok", Reason: "bundle_rejected", Detail: mustJSON(map[string]any{"instance": i.Name, "reason": i.Ack.Reason})})
			}
			// An instance that was handed the candidate and then went quiet
			// is the signature of a policy that cut off its own management.
			if gotCandidate && now.Sub(i.Issued.At) > s.Config.SilenceHalt && now.Sub(i.LastSeen) > s.Config.SilenceHalt {
				changed = true
				if err := s.halt(tx, &rel, ver, "instance "+i.Name+" stopped reporting after receiving the candidate"); err != nil {
					return err
				}
				return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.halt", Resource: "release/" + rel.ID, Outcome: "ok", Reason: "instance_silent", Detail: mustJSON(map[string]any{"instance": i.Name})})
			}
			if tg[i.Name] && i.Active != nil && i.Active.Hash == rel.Policy.Hash {
				confirmed++
			}
		}
		if why := s.refusalsRose(insts, rel.Policy.Hash, ro.Stable); why != nil {
			changed = true
			if err := s.halt(tx, &rel, ver, why.reason); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.halt", Resource: "release/" + rel.ID, Outcome: "ok", Reason: "refusals_rose", Detail: mustJSON(why)})
		}
		if why := s.latencyRose(insts, rel.Policy.Hash, ro.Stable); why != nil {
			changed = true
			if err := s.halt(tx, &rel, ver, why.reason); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.halt", Resource: "release/" + rel.ID, Outcome: "ok", Reason: "latency_rose", Detail: mustJSON(why)})
		}
		if why := s.answersWorse(insts, rel.Policy.Hash, ro.Stable); why != nil {
			changed = true
			if err := s.halt(tx, &rel, ver, why.reason); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.halt", Resource: "release/" + rel.ID, Outcome: "ok", Reason: why.code, Detail: mustJSON(why)})
		}
		if confirmed < len(tg) || now.Sub(rel.StageSince) < s.Config.Soak {
			return nil
		}
		changed = true
		if rel.Stage+1 < len(rel.Stages) {
			rel.Stage++
			rel.StageSince = now
			if _, err := tx.PutDoc(kindRelease, envID(env, rel.ID), rel, ver); err != nil {
				return err
			}
			return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.advance", Resource: "release/" + rel.ID, Outcome: "ok", Detail: mustJSON(map[string]any{"percent": rel.Percent(), "confirmed": confirmed})})
		}
		rel.State, rel.FinishedAt = StateCompleted, &now
		if _, err := tx.PutDoc(kindRelease, envID(env, rel.ID), rel, ver); err != nil {
			return err
		}
		ro.Stable, ro.Candidate, ro.ReleaseID = &rel.Policy, nil, ""
		if _, err := tx.PutDoc(kindRollout, env, ro, rver); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "release.complete", Resource: "release/" + rel.ID, Outcome: "ok", Detail: mustJSON(map[string]any{"policy": rel.Policy, "confirmed": confirmed})})
	})
	if err != nil && !errors.Is(err, store.ErrConflict) {
		s.Log.Error("rollout tick failed", "tenant", tenant, "environment", env, "error", err)
	}
	if changed && err == nil {
		s.wake(tenant + "/" + env)
		return true
	}
	return false
}

type refusalRise struct {
	reason          string
	CandidateEvents int64   `json:"candidateEvents"`
	CandidateShare  float64 `json:"candidateShare"`
	StableEvents    int64   `json:"stableEvents"`
	StableShare     float64 `json:"stableShare"`
	BeforeEvents    int64   `json:"beforeEvents"`
	BeforeShare     float64 `json:"beforeShare"`
}

// refusalsRose compares the refusal share of instances that apply the
// candidate with that of instances still on the stable policy. A candidate
// that suddenly refuses what used to be allowed - a rule that cuts off
// legitimate work - stops its own rollout like a rejected bundle does.
//
// Two rules apply. A coarse one needs few events. A fine one catches a rise of
// half a percentage point, but only when it is too large to be chance and
// holds against both what the same instances refused before and what the
// stable ones refuse: instances differ from each other, and so do hours.
func (s *Server) refusalsRose(insts []Instance, candidate string, stable *PolicyRef) *refusalRise {
	cfg := s.Config.RefusalHalt
	if cfg.MinEvents < 0 {
		return nil
	}
	minEvents, floor, factor := cfg.MinEvents, cfg.Floor, cfg.Factor
	if minEvents == 0 {
		minEvents = 200
	}
	if floor == 0 {
		floor = 0.10
	}
	if factor == 0 {
		factor = 3
	}
	var r refusalRise
	var cDenied, sDenied, bDenied int64
	for _, i := range insts {
		switch {
		case i.Outcomes.Policy == candidate:
			r.CandidateEvents += i.Outcomes.Events
			cDenied += i.Outcomes.Denied
			r.BeforeEvents += i.OutcomesBefore.Events
			bDenied += i.OutcomesBefore.Denied
		case stable != nil && i.Outcomes.Policy == stable.Hash:
			r.StableEvents += i.Outcomes.Events
			sDenied += i.Outcomes.Denied
		}
	}
	if r.CandidateEvents < minEvents {
		return nil
	}
	r.CandidateShare = float64(cDenied) / float64(r.CandidateEvents)
	if r.StableEvents > 0 {
		r.StableShare = float64(sDenied) / float64(r.StableEvents)
	}
	if r.BeforeEvents > 0 {
		r.BeforeShare = float64(bDenied) / float64(r.BeforeEvents)
	}
	coarse := r.CandidateShare > floor && r.CandidateShare > factor*r.StableShare
	rise, riseEvents := cfg.Rise, cfg.RiseMinEvents
	if rise == 0 {
		rise = 0.005
	}
	if riseEvents == 0 {
		riseEvents = 2000
	}
	fine := rise > 0 && min(r.CandidateEvents, r.BeforeEvents) >= riseEvents &&
		roseBy(rise, cDenied, r.CandidateEvents, bDenied, r.BeforeEvents) &&
		(r.StableEvents < riseEvents || roseBy(rise, cDenied, r.CandidateEvents, sDenied, r.StableEvents))
	if !coarse && !fine {
		return nil
	}
	r.reason = fmt.Sprintf("instances on the candidate refused %.1f%% of %d events, against %.1f%% on the stable policy and %.1f%% on the same instances before", 100*r.CandidateShare, r.CandidateEvents, 100*r.StableShare, 100*r.BeforeShare)
	return &r
}

// roseBy reports whether the share a/n is at least rise above b/m, and the
// difference is more than four standard errors: a rollout is checked on
// every sync, so a weaker test would halt good releases by chance.
func roseBy(rise float64, a, n, b, m int64) bool {
	p, q := float64(a)/float64(n), float64(b)/float64(m)
	pool := float64(a+b) / float64(n+m)
	se := math.Sqrt(pool * (1 - pool) * (1/float64(n) + 1/float64(m)))
	return p-q >= rise && p-q > 4*se
}

type latencyRise struct {
	reason      string
	Decisions   int64   `json:"decisions"`
	CandidateMs float64 `json:"candidateP99Ms"`
	BeforeMs    float64 `json:"beforeP99Ms,omitempty"`
	StableMs    float64 `json:"stableP99Ms,omitempty"`
}

// latencyRose compares the p99 decision time on the candidate with what the
// same instances had under their previous policy, and with the instances
// still on the stable one. Both must be exceeded where both are known: slower
// machines are slower before too, and a busy hour slows the stable ones as
// well. With neither to compare against there is no verdict.
func (s *Server) latencyRose(insts []Instance, candidate string, stable *PolicyRef) *latencyRise {
	cfg := s.Config.LatencyHalt
	if cfg.MinSamples < 0 {
		return nil
	}
	minimum, floor, growth := cfg.MinSamples, cfg.Floor, cfg.Growth
	if minimum == 0 {
		minimum = 2000
	}
	if floor == 0 {
		floor = 5 * time.Millisecond
	}
	if growth == 0 {
		growth = 0.20
	}
	var now, before, other timing.Counts
	for _, i := range insts {
		switch {
		case i.Outcomes.Policy == candidate:
			now, before = now.Plus(i.Latency), before.Plus(i.LatencyBefore)
		case stable != nil && i.Outcomes.Policy == stable.Hash:
			other = other.Plus(i.Latency)
		}
	}
	p99 := now.Quantile(0.99)
	if now.Total() < minimum || p99 <= floor {
		return nil
	}
	ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	r := latencyRise{Decisions: now.Total(), CandidateMs: ms(p99)}
	compared := false
	for _, base := range []struct {
		counts timing.Counts
		ms     *float64
	}{{before, &r.BeforeMs}, {other, &r.StableMs}} {
		if base.counts.Total() < minimum {
			continue
		}
		compared = true
		*base.ms = ms(base.counts.Quantile(0.99))
		if r.CandidateMs <= (1+growth)*(*base.ms) {
			return nil
		}
	}
	if !compared {
		return nil
	}
	r.reason = fmt.Sprintf("decisions on the candidate take %.1f ms (p99 of %d), against %.1f ms before and %.1f ms on the stable policy (0: too few to tell)", r.CandidateMs, r.Decisions, r.BeforeMs, r.StableMs)
	return &r
}

type answersReport struct {
	code, reason    string
	Answers         int64   `json:"answers"`
	CandidateMs     float64 `json:"candidateP99Ms"`
	BeforeMs        float64 `json:"beforeP99Ms,omitempty"`
	StableMs        float64 `json:"stableP99Ms,omitempty"`
	CandidateFailed float64 `json:"candidateFailedShare"`
	BeforeFailed    float64 `json:"beforeFailedShare"`
	StableFailed    float64 `json:"stableFailedShare"`
}

// answersWorse asks whether the applications behind the gateways fail more
// or answer more slowly under the candidate: a policy that takes away a
// header, a route or a destination shows there and not in the decisions. The
// comparison is that of refusals and of decision times, both baselines
// included. Applications vary far more than decisions, so the slower answers
// also have to be more than chance would put beyond the limit.
func (s *Server) answersWorse(insts []Instance, candidate string, stable *PolicyRef) *answersReport {
	var now, before, other Answers
	for _, i := range insts {
		switch {
		case i.Outcomes.Policy == candidate:
			now, before = now.plus(i.Answers), before.plus(i.AnswersBefore)
		case stable != nil && i.Outcomes.Policy == stable.Hash:
			other = other.plus(i.Answers)
		}
	}
	ms := func(c timing.Counts) float64 { return float64(c.Quantile(0.99)) / float64(time.Millisecond) }
	part := func(a Answers) float64 { return float64(a.Failed) / float64(max(a.Counts.Total(), 1)) }
	r := &answersReport{Answers: now.Counts.Total(), CandidateMs: ms(now.Counts), BeforeMs: ms(before.Counts), StableMs: ms(other.Counts),
		CandidateFailed: part(now), BeforeFailed: part(before), StableFailed: part(other)}
	// worse holds a test against every baseline that is large enough.
	worse := func(minimum int64, test func(base Answers) bool) bool {
		if now.Counts.Total() < minimum {
			return false
		}
		compared := false
		for _, base := range []Answers{before, other} {
			if base.Counts.Total() < minimum {
				continue
			}
			if compared = true; !test(base) {
				return false
			}
		}
		return compared
	}

	rise, enough := s.Config.RefusalHalt.Rise, s.Config.RefusalHalt.RiseMinEvents
	if rise == 0 {
		rise = 0.005
	}
	if enough == 0 {
		enough = 2000
	}
	if rise > 0 && worse(enough, func(base Answers) bool {
		return roseBy(rise, now.Failed, now.Counts.Total(), base.Failed, base.Counts.Total())
	}) {
		r.code = "answers_failing"
		r.reason = fmt.Sprintf("applications behind the candidate failed %.1f%% of %d requests, against %.1f%% before and %.1f%% on the stable policy", 100*r.CandidateFailed, r.Answers, 100*r.BeforeFailed, 100*r.StableFailed)
		return r
	}

	cfg := s.Config.LatencyHalt
	minimum, floor, growth := cfg.MinSamples, cfg.Floor, cfg.Growth
	if minimum == 0 {
		minimum = 2000
	}
	if floor == 0 {
		floor = 5 * time.Millisecond
	}
	if growth == 0 {
		growth = 0.20
	}
	if minimum > 0 && now.Counts.Quantile(0.99) > floor && worse(minimum, func(base Answers) bool {
		limit := time.Duration((1 + growth) * float64(base.Counts.Quantile(0.99)))
		expected := 0.01 * float64(now.Counts.Total())
		return now.Counts.Quantile(0.99) > limit && float64(now.Counts.Above(limit)) > expected+4*math.Sqrt(expected)
	}) {
		r.code = "answers_slower"
		r.reason = fmt.Sprintf("applications behind the candidate take %.1f ms (p99 of %d), against %.1f ms before and %.1f ms on the stable policy (0: too few to tell)", r.CandidateMs, r.Answers, r.BeforeMs, r.StableMs)
		return r
	}
	return nil
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// ---- bundles ---------------------------------------------------------------

func targetOf(kind, site string) string {
	if kind == identity.RoleConnector || kind == identity.RoleAgent {
		return compile.SiteTarget(site)
	}
	return compile.TargetEdge
}

// desired returns the policy an instance should run right now.
func desired(ro *Rollout, rel *Release, insts []Instance, name string) *PolicyRef {
	if ro.Candidate != nil && rel != nil && targeted(insts, rel.Percent())[name] {
		return ro.Candidate
	}
	return ro.Stable
}

// bundleFor returns the bundle an instance should receive now, or nil when it
// already runs the right one. A new bundle is minted when the policy for the
// instance changed or the one it holds is past half of its lifetime.
func (s *Server) bundleFor(ctx context.Context, tenant, env, name string) (*dsse.Envelope, error) {
	return s.mintBundle(ctx, tenant, env, name, false)
}

// mintBundle is bundleFor; force mints a new bundle even when the instance
// already runs the right one (an offline package carries its own).
func (s *Server) mintBundle(ctx context.Context, tenant, env, name string, force bool) (*dsse.Envelope, error) {
	s.mintMu.Lock()
	defer s.mintMu.Unlock()

	var (
		inst      Instance
		want      *PolicyRef
		rev       *store.Revision
		resend    json.RawMessage
		seq       int64
		rset      revocation.Set
		approvals []signer.Approval
		rollback  int64
	)
	now := s.now()
	target := ""
	err := s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		resend, want = nil, nil
		if _, err := tx.GetDoc(kindInstance, envID(env, name), &inst); err != nil {
			return err
		}
		target = targetOf(inst.Kind, inst.Site)
		ro, _, err := loadRollout(tx, env)
		if err != nil {
			return err
		}
		var rel *Release
		if ro.Candidate != nil {
			rel = &Release{}
			if _, err := tx.GetDoc(kindRelease, envID(env, ro.ReleaseID), rel); err != nil {
				return err
			}
			rollback = rel.RollbackOf
		}
		insts, err := listEnv[Instance](tx, kindInstance, env)
		if err != nil {
			return err
		}
		want = desired(ro, rel, insts, name)
		if want == nil {
			return nil
		}
		cur, err := tx.Revocations(env)
		if err != nil {
			return err
		}
		epochNow := cur.Epoch
		is := inst.Issued
		fresh := is != nil && is.Policy.Hash == want.Hash && is.NotAfter.Sub(now) > s.Config.BundleTTL/2
		if fresh && inst.Revision == is.Revision && !force {
			want = nil // the instance confirmed the bundle it should have
			return nil
		}
		if !force && fresh && inst.Revision < is.Revision && is.Epoch == epochNow && !(inst.Ack != nil && inst.Ack.Status == "rejected" && inst.Ack.Revision == is.Revision) {
			// Issued but not yet active (the answer may have been lost):
			// send the same bundle again instead of burning revisions.
			var sb storedBundle
			if _, err := tx.GetDoc(kindBundle, envID(env, name), &sb); err == nil && sb.Issued.Revision == is.Revision {
				resend = sb.Envelope
				return nil
			}
		}
		if inst.Ack != nil && inst.Ack.Status == "rejected" && is != nil && inst.Ack.Revision == is.Revision && is.Policy.Hash == want.Hash && now.Sub(is.At) < 10*time.Second {
			want = nil // do not hammer an instance that just refused this policy
			return nil
		}
		if rev, err = tx.GetRevisionNumber(env, want.Number); err != nil {
			return err
		}
		apps, err := tx.ListApprovals(env, rev.Hash)
		if err != nil {
			return err
		}
		approvals = approvals[:0]
		for _, a := range apps {
			var sig approvalSig
			tx.GetDoc(kindApproval, envID(env, strings.TrimPrefix(rev.Hash, "sha256:")+"/"+a.Approver), &sig)
			approvals = append(approvals, signer.Approval{Approver: a.Approver, Signature: sig.Signature})
		}
		if rset, err = tx.Revocations(env); err != nil {
			return err
		}
		// The revision counter is per target and never goes back.
		var ctr struct {
			N int64 `json:"n"`
		}
		ver, err := tx.GetDoc(kindCounter, envID(env, "bundle/"+target), &ctr)
		if errors.Is(err, store.ErrNotFound) {
			ver = store.MustCreate
		} else if err != nil {
			return err
		}
		ctr.N++
		if ctr.N <= inst.Revision {
			ctr.N = inst.Revision + 1
		}
		seq = ctr.N
		_, err = tx.PutDoc(kindCounter, envID(env, "bundle/"+target), ctr, ver)
		return err
	})
	if err != nil {
		return nil, err
	}
	if resend != nil {
		return dsse.Parse(resend)
	}
	if want == nil {
		return nil, nil
	}

	res, err := s.engines.get(tenant, env, rev)
	if err != nil {
		return nil, err
	}
	content, err := json.Marshal(res.For(target, *want))
	if err != nil {
		return nil, err
	}
	m := bundle.Manifest{
		Tenant: tenant, Environment: env, Revision: seq, Target: target, MinAgentVersion: s.Config.MinAgentVersion,
		CreatedAt: now.Unix(), NotBefore: now.Add(-30 * time.Second).Unix(), NotAfter: now.Add(s.Config.BundleTTL).Unix(),
		Content: content, RollbackOf: rollback, Revocations: rset,
	}
	env0, err := bundle.Seal(m)
	if err != nil {
		return nil, err
	}
	if err := env0.Sign(s.Keys.Bundle.ID, s.Keys.Bundle.Signer()); err != nil {
		return nil, err
	}
	signed := env0
	if s.Cosigner != nil {
		// The independent signer re-derives the content from the approved
		// source. If it refuses, nothing is distributed.
		signed, err = s.Cosigner.Cosign(ctx, signer.Request{Envelope: env0.Marshal(), Source: rev.Source, Author: rev.Author, Approvals: approvals})
		if err != nil {
			s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
				return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "signer", Action: "bundle.refuse", Resource: "instance/" + name, Outcome: "deny", Reason: signer.CodeOf(err), Detail: mustJSON(map[string]any{"policy": want, "revision": seq, "target": target})})
			})
			return nil, err
		}
	}
	issued := Issued{Revision: seq, Hash: signed.Hash(), Policy: *want, Target: target, At: now, NotAfter: time.Unix(m.NotAfter, 0), Epoch: rset.Epoch}
	err = s.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		var cur Instance
		ver, err := tx.GetDoc(kindInstance, envID(env, name), &cur)
		if err != nil {
			return err
		}
		cur.Issued = &issued
		if _, err := tx.PutDoc(kindInstance, envID(env, name), cur, ver); err != nil {
			return err
		}
		if _, err := tx.PutDoc(kindBundle, envID(env, name), storedBundle{Issued: issued, Envelope: signed.Marshal()}, store.AnyVersion); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "control", Actor: "rollout", Action: "bundle.issue", Resource: "instance/" + name, Outcome: "ok", Detail: mustJSON(issued)})
	})
	if err != nil {
		return nil, err
	}
	return signed, nil
}
