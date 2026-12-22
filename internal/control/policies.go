package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/policy"
	"github.com/brstic/stit/internal/store"
)

type policyBody struct {
	Environment string `json:"environment"`
	Source      string `json:"source"`
	Summary     string `json:"summary"`
}

func summary(res *compile.Result) map[string]int {
	if res == nil || res.Set == nil {
		return map[string]int{}
	}
	s := res.Set
	return map[string]int{
		"services": len(s.Services), "workloads": len(s.Workloads), "accessPolicies": len(s.Access), "operationPolicies": len(s.Operations),
		"routePolicies": len(s.Routes), "egressPolicies": len(s.Egress), "mandatoryDenies": len(s.Denies), "tests": compile.Cases(s),
	}
}

func issuesOrEmpty(i []policy.Issue) []policy.Issue {
	if i == nil {
		return []policy.Issue{}
	}
	return i
}

// validatePolicy checks a document without storing anything.
func (s *Server) validatePolicy(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var b policyBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	res, cerr := compile.Tested(c.p.Tenant, env, []byte(b.Source))
	if cerr != nil && !errors.Is(cerr, compile.ErrInvalid) {
		return nil, cerr
	}
	return ok(map[string]any{"valid": cerr == nil, "hash": res.Hash, "issues": issuesOrEmpty(res.Issues), "summary": summary(res)})
}

// createRevision stores an immutable policy revision. It grants nothing: a
// revision takes effect only through an approved release.
func (s *Server) createRevision(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleServiceOwner); err != nil {
		return nil, err
	}
	var b policyBody
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	env, err := c.envFrom(b.Environment)
	if err != nil {
		return nil, err
	}
	res, cerr := compile.Tested(c.p.Tenant, env, []byte(b.Source))
	if errors.Is(cerr, compile.ErrInvalid) {
		e := fail(http.StatusUnprocessableEntity, "policy_invalid", "the policy has errors")
		e.Extra = map[string]any{"issues": issuesOrEmpty(res.Issues)}
		return nil, e
	}
	if cerr != nil {
		return nil, cerr
	}
	var rev *store.Revision
	existed := false
	err = s.tx(c, func(tx store.Tx) error {
		if r, err := tx.GetRevision(env, res.Hash); err == nil {
			rev, existed = r, true
			return nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		issues, _ := json.Marshal(issuesOrEmpty(res.Issues))
		rev = &store.Revision{Environment: env, Hash: res.Hash, Source: b.Source, Author: c.p.Subject, Summary: b.Summary, Issues: issues, CreatedAt: s.now()}
		if err := tx.InsertRevision(rev); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("policy.propose", "policy/"+env+"/"+strconv.FormatInt(rev.Number, 10), "ok", "", map[string]any{"hash": res.Hash, "summary": b.Summary}))
	})
	if err != nil {
		return nil, err
	}
	body := map[string]any{"environment": env, "number": rev.Number, "hash": rev.Hash, "author": rev.Author, "issues": issuesOrEmpty(res.Issues), "summary": summary(res), "existed": existed}
	if existed {
		return ok(body)
	}
	return created(body)
}

type revisionView struct {
	Environment string           `json:"environment"`
	Number      int64            `json:"number"`
	Hash        string           `json:"hash"`
	Author      string           `json:"author"`
	Summary     string           `json:"summary,omitempty"`
	CreatedAt   any              `json:"createdAt"`
	Approvals   []store.Approval `json:"approvals"`
	State       string           `json:"state"` // proposed, approved, rolling, active
	Source      string           `json:"source,omitempty"`
	Issues      json.RawMessage  `json:"issues,omitempty"`
}

func (s *Server) viewRevision(tx store.Tx, r *store.Revision, ro *Rollout, withSource bool) (revisionView, error) {
	apps, err := tx.ListApprovals(r.Environment, r.Hash)
	if err != nil {
		return revisionView{}, err
	}
	if apps == nil {
		apps = []store.Approval{}
	}
	v := revisionView{Environment: r.Environment, Number: r.Number, Hash: r.Hash, Author: r.Author, Summary: r.Summary, CreatedAt: r.CreatedAt, Approvals: apps, State: "proposed"}
	if len(apps) > 0 {
		v.State = "approved"
	}
	if ro != nil {
		if ro.Candidate != nil && ro.Candidate.Hash == r.Hash {
			v.State = "rolling"
		}
		if ro.Stable != nil && ro.Stable.Hash == r.Hash {
			v.State = "active"
		}
	}
	if withSource {
		v.Source, v.Issues = r.Source, r.Issues
	}
	return v, nil
}

func loadRollout(tx store.Tx, env string) (*Rollout, int64, error) {
	var ro Rollout
	ver, err := tx.GetDoc(kindRollout, env, &ro)
	if errors.Is(err, store.ErrNotFound) {
		return &ro, store.MustCreate, nil
	}
	return &ro, ver, err
}

func (s *Server) listRevisions(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	out := []revisionView{}
	err := s.tx(c, func(tx store.Tx) error {
		ro, _, err := loadRollout(tx, c.env)
		if err != nil {
			return err
		}
		revs, err := tx.ListRevisions(c.env, 100)
		if err != nil {
			return err
		}
		for i := range revs {
			v, err := s.viewRevision(tx, &revs[i], ro, false)
			if err != nil {
				return err
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"environment": c.env, "revisions": out})
}

func (s *Server) getRevision(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var v revisionView
	err := s.tx(c, func(tx store.Tx) error {
		r, err := tx.GetRevisionNumber(c.env, atoi64(c.r.PathValue("number")))
		if err != nil {
			return err
		}
		ro, _, err := loadRollout(tx, c.env)
		if err != nil {
			return err
		}
		v, err = s.viewRevision(tx, r, ro, true)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(v)
}

// approveRevision records the approval of exactly one hash by somebody other
// than its author.
func (s *Server) approveRevision(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	if err := s.spareKey(c); err != nil {
		return nil, err
	}
	var b struct {
		Hash      string `json:"hash"`
		Comment   string `json:"comment"`
		Signature string `json:"signature"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	var v revisionView
	err := s.tx(c, func(tx store.Tx) error {
		r, err := tx.GetRevisionNumber(c.env, atoi64(c.r.PathValue("number")))
		if err != nil {
			return err
		}
		// The reviewer states the hash they reviewed. If the number now
		// points at something else, the approval does not apply.
		if b.Hash != r.Hash {
			return fail(http.StatusConflict, "hash_mismatch", "the approval names a different hash than revision %d has", r.Number)
		}
		if r.Author == c.p.Subject {
			return store.ErrSelfApproval
		}
		if err := tx.InsertApproval(store.Approval{Environment: c.env, Hash: r.Hash, Approver: c.p.Subject, Role: authn.RoleSecurityReviewer, Comment: b.Comment, At: s.now()}); err != nil {
			if errors.Is(err, store.ErrConflict) {
				return fail(http.StatusConflict, "already_approved", "this reviewer already approved the revision")
			}
			return err
		}
		if b.Signature != "" {
			if _, err := tx.PutDoc(kindApproval, envID(c.env, strings.TrimPrefix(r.Hash, "sha256:")+"/"+c.p.Subject), approvalSig{Approver: c.p.Subject, Signature: b.Signature}, store.AnyVersion); err != nil {
				return err
			}
		}
		if err := tx.AppendAudit(c.audit("policy.approve", "policy/"+c.env+"/"+strconv.FormatInt(r.Number, 10), "ok", "", map[string]any{"hash": r.Hash, "comment": b.Comment, "signed": b.Signature != ""})); err != nil {
			return err
		}
		ro, _, err := loadRollout(tx, c.env)
		if err != nil {
			return err
		}
		v, err = s.viewRevision(tx, r, ro, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return created(v)
}

// ---- drafts: the editable working copy, protected by If-Match --------------

func etag(version int64) string { return `"` + strconv.FormatInt(version, 10) + `"` }

// precondition reads If-Match / If-None-Match and returns the version the
// write must find.
func precondition(r *http.Request) (int64, error) {
	if r.Header.Get("If-None-Match") == "*" {
		return store.MustCreate, nil
	}
	m := strings.Trim(r.Header.Get("If-Match"), `" `)
	if m == "" {
		return 0, fail(http.StatusPreconditionRequired, "precondition_required", "send If-Match with the version you edited, or If-None-Match: * to create")
	}
	v, err := strconv.ParseInt(m, 10, 64)
	if err != nil || v <= 0 {
		return 0, fail(http.StatusBadRequest, "invalid_precondition", "If-Match must carry a version")
	}
	return v, nil
}

func stale(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return fail(http.StatusPreconditionFailed, "precondition_failed", "the document changed since you read it")
	}
	return err
}

type draft struct {
	Source    string `json:"source"`
	UpdatedBy string `json:"updatedBy"`
}

func (s *Server) getDraft(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	env := c.r.PathValue("environment")
	if !nameRe.MatchString(env) {
		return nil, errNotFound
	}
	var d draft
	var ver int64
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		ver, err = tx.GetDoc(kindDraft, env, &d)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &response{Status: 200, Body: map[string]any{"environment": env, "source": d.Source, "updatedBy": d.UpdatedBy, "version": ver}, Header: map[string]string{"ETag": etag(ver)}}, nil
}

func (s *Server) putDraft(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleServiceOwner); err != nil {
		return nil, err
	}
	env := c.r.PathValue("environment")
	if !nameRe.MatchString(env) {
		return nil, errNotFound
	}
	want, err := precondition(c.r)
	if err != nil {
		return nil, err
	}
	var b struct {
		Source string `json:"source"`
	}
	if err := c.decode(&b); err != nil {
		return nil, err
	}
	var ver int64
	err = s.tx(c, func(tx store.Tx) error {
		var err error
		ver, err = tx.PutDoc(kindDraft, env, draft{Source: b.Source, UpdatedBy: c.p.Subject}, want)
		return stale(err)
	})
	if err != nil {
		return nil, err
	}
	return &response{Status: 200, Body: map[string]any{"environment": env, "version": ver}, Header: map[string]string{"ETag": etag(ver)}}, nil
}

func (s *Server) getManagement(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	var m Management
	var ver int64
	err := s.tx(c, func(tx store.Tx) error {
		var err error
		ver, err = tx.GetDoc(kindManagement, c.env, &m)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &response{Status: 200, Body: map[string]any{"environment": c.env, "invariants": m.Invariants, "limits": m.Limits, "version": ver}, Header: map[string]string{"ETag": etag(ver)}}, nil
}

// putManagement declares the access every release must preserve and the rights
// none may go beyond. Removing an entry is as sensitive as releasing a policy.
// A body without `limits` keeps the ones there are: a client that does not
// know them must not remove them.
func (s *Server) putManagement(c *reqCtx) (*response, error) {
	if err := s.privileged(c, authn.RoleSecurityReviewer); err != nil {
		return nil, err
	}
	if err := s.spareKey(c); err != nil {
		return nil, err
	}
	want, err := precondition(c.r)
	if err != nil {
		return nil, err
	}
	var m Management
	if err := c.decode(&m); err != nil {
		return nil, err
	}
	for _, inv := range m.Invariants {
		if !nameRe.MatchString(inv.Service) || !policy.ValidPrincipal(inv.Principal) {
			return nil, fail(http.StatusBadRequest, "invalid_invariant", "an invariant needs a service name and a principal")
		}
	}
	for _, l := range m.Limits {
		valid := (l.Service == "") != (l.Operation == "") && len(l.Only) <= 100 && (l.Service == "" || nameRe.MatchString(l.Service)) && len(l.Operation) <= 128
		for _, p := range l.Only {
			w, isWorkload := strings.CutPrefix(p, "workload:")
			valid = valid && (isWorkload && nameRe.MatchString(w) || policy.ValidPrincipal(p))
		}
		if !valid {
			return nil, fail(http.StatusBadRequest, "invalid_limit", "a limit needs either a service or an operation, and the principals that may have it")
		}
	}
	var ver int64
	err = s.tx(c, func(tx store.Tx) error {
		if m.Limits == nil {
			var old Management
			if _, err := tx.GetDoc(kindManagement, c.env, &old); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			m.Limits = old.Limits
		}
		var err error
		if ver, err = tx.PutDoc(kindManagement, c.env, m, want); err != nil {
			return stale(err)
		}
		return tx.AppendAudit(c.audit("management.update", "management/"+c.env, "ok", "", m))
	})
	if err != nil {
		return nil, err
	}
	return &response{Status: 200, Body: map[string]any{"environment": c.env, "version": ver}, Header: map[string]string{"ETag": etag(ver)}}, nil
}
