// Package anomaly is the first, deterministic version of anomaly detection:
// fixed thresholds and deviation from the profile of the same identity.
//
// What it may do on its own is deliberately small. The only automatic
// reaction is a time-limited reduction of the budgets of one identity or one
// process, never to zero, lifted by the clock or by an operator. Anything
// wider (a ban for everyone, isolating a site, changing administrative
// rights) has no code path here: the detector can describe such a step as a
// recommendation, and people with names carry it out through the privileged
// API.
//
// Learning stops while an incident is open, so that an attack is not folded
// into what counts as normal, and starts again only when an operator says
// so. A change of rules is a proposal until a second person confirms it.
//
// There is no model here. Models come when there are labelled incidents and a
// measured false-alarm rate to judge them by.
package anomaly

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scope says what a key names.
type Scope string

const (
	// Identity is one person, service account or AI agent.
	Identity Scope = "identity"
	// Process is one workload.
	Process Scope = "process"
)

// Window is the unit of counting.
const Window = time.Minute

// Limits of the automatic reaction. They are constants, not configuration:
// raising them is a change of what the system may do without a person.
const (
	// MaxRestriction is the longest an automatic restriction lasts.
	MaxRestriction = time.Hour
	// MinPercent is the least an automatic restriction leaves: capacity
	// reserved so that the owner of the identity can still work and take
	// part in the recovery.
	MinPercent = 10
)

// Rule is one threshold on one metric.
type Rule struct {
	Name   string `json:"name"`
	Scope  Scope  `json:"scope"`
	Metric string `json:"metric"`
	// Absolute fires when one window reaches this value. 0 disables it.
	Absolute int64 `json:"absolute,omitempty"`
	// Factor fires when one window reaches Factor times the profile's
	// average, provided the profile holds at least MinWindows windows and
	// the value is at least Floor. 0 disables it.
	Factor     float64 `json:"factor,omitempty"`
	MinWindows int     `json:"minWindows,omitempty"`
	Floor      int64   `json:"floor,omitempty"`
	// Percent and Minutes describe the reaction: budgets of the key are
	// cut to Percent of their limit for Minutes.
	Percent int `json:"percent"`
	Minutes int `json:"minutes"`
}

func (r Rule) validate() error {
	switch {
	case r.Name == "" || r.Metric == "":
		return errors.New("anomaly: a rule needs a name and a metric")
	case r.Scope != Identity && r.Scope != Process:
		return fmt.Errorf("anomaly: rule %s: the automatic reaction covers one identity or one process, not %q", r.Name, r.Scope)
	case r.Absolute <= 0 && r.Factor <= 0:
		return fmt.Errorf("anomaly: rule %s has no threshold", r.Name)
	case r.Absolute < 0 || r.Factor < 0 || (r.Factor > 0 && r.Factor <= 1):
		return fmt.Errorf("anomaly: rule %s: thresholds must be positive and a factor above 1", r.Name)
	case r.Percent < MinPercent || r.Percent >= 100:
		return fmt.Errorf("anomaly: rule %s: the reduced budget must be between %d%% and 99%%", r.Name, MinPercent)
	case r.Minutes < 1 || time.Duration(r.Minutes)*time.Minute > MaxRestriction:
		return fmt.Errorf("anomaly: rule %s: a restriction lasts between 1 minute and %s", r.Name, MaxRestriction)
	}
	return nil
}

// DefaultRules are the thresholds a new organisation starts with.
func DefaultRules() []Rule {
	return []Rule{
		// Refusals are cheap to cause and say the most: probing for what
		// is allowed looks exactly like this.
		{Name: "refusals-absolute", Scope: Identity, Metric: "refused", Absolute: 60, Percent: 20, Minutes: 15},
		{Name: "refusals-unusual", Scope: Identity, Metric: "refused", Factor: 8, MinWindows: 30, Floor: 10, Percent: 50, Minutes: 15},
		// Volume against the identity's own history.
		{Name: "cost-unusual", Scope: Identity, Metric: "cost", Factor: 10, MinWindows: 60, Floor: 500, Percent: 50, Minutes: 10},
		{Name: "objects-unusual", Scope: Identity, Metric: "objects", Factor: 10, MinWindows: 60, Floor: 200, Percent: 25, Minutes: 30},
		{Name: "process-refusals", Scope: Process, Metric: "refused", Absolute: 600, Percent: 50, Minutes: 10},
	}
}

// Finding is one crossing of a threshold.
type Finding struct {
	ID       string    `json:"id"`
	At       time.Time `json:"at"`
	Rule     string    `json:"rule"`
	Scope    Scope     `json:"scope"`
	Key      string    `json:"key"`
	Metric   string    `json:"metric"`
	Value    int64     `json:"value"`
	Baseline float64   `json:"baseline"`
	// Threshold is the value that was reached.
	Threshold float64 `json:"threshold"`
	// Restriction is the automatic reaction that was taken (nil when the
	// key is exempt).
	Restriction *Restriction `json:"restriction,omitempty"`
	// Recommendation is set when the pattern is wider than one key. It is
	// text for people; nothing acts on it.
	Recommendation string `json:"recommendation,omitempty"`
}

// Restriction cuts the budgets of one key for a while.
type Restriction struct {
	ID      string    `json:"id"`
	Scope   Scope     `json:"scope"`
	Key     string    `json:"key"`
	Percent int       `json:"percent"`
	From    time.Time `json:"from"`
	Until   time.Time `json:"until"`
	Rule    string    `json:"rule"`
	Finding string    `json:"finding"`
	// LiftedBy is set when an operator ended it early.
	LiftedBy string `json:"liftedBy,omitempty"`
}

// Active reports whether the restriction applies at t.
func (r Restriction) Active(t time.Time) bool {
	return r.LiftedBy == "" && !t.Before(r.From) && t.Before(r.Until)
}

// Apply returns the limit a budget of limit units has under r. It never
// returns less than 1 for a positive limit.
func (r Restriction) Apply(limit int64) int64 {
	if limit <= 0 {
		return limit
	}
	p := r.Percent
	if p < MinPercent {
		p = MinPercent
	}
	out := (limit*int64(p) + 99) / 100
	if out < 1 {
		out = 1
	}
	return out
}

// Proposal is a change of rules waiting for a second person.
type Proposal struct {
	ID         string    `json:"id"`
	Rules      []Rule    `json:"rules"`
	ProposedBy string    `json:"proposedBy"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
}

// Incident is the state learning is in.
type Incident struct {
	Open bool `json:"open"`
	// Since is when learning stopped; Finding is what stopped it.
	Since   time.Time `json:"since,omitempty"`
	Finding string    `json:"finding,omitempty"`
	// ResumedBy and ResumedAt describe the last confirmation; LastSince is
	// when that incident began. Windows between the two are never learned.
	ResumedBy string    `json:"resumedBy,omitempty"`
	ResumedAt time.Time `json:"resumedAt,omitempty"`
	LastSince time.Time `json:"lastSince,omitempty"`
}

type series struct {
	scope  Scope
	key    string
	metric string
}

type profile struct {
	// mean is an exponentially weighted average of closed windows.
	mean    float64
	windows int
	// current window
	start time.Time
	value int64
	// fired holds the rules that already fired in the current window.
	fired map[string]bool
	// tainted marks a window in which a rule fired: it is never learned.
	tainted bool
	last    time.Time
}

// Series names what is counted: one metric of one key.
type Series struct {
	Scope  Scope
	Key    string
	Metric string
}

// Shared keeps counts, profiles and the state of learning where every
// replica of the control plane sees them. Without it a detector counts only
// what its own process saw, and an attempt spread over replicas stays under
// every threshold.
type Shared interface {
	// Count adds n to the series' current window, first learning every
	// window that closed since the profile was last updated (skipping
	// windows marked by a finding and windows of an incident), and returns
	// the current window's value and the profile.
	Count(now time.Time, s Series, n int64, alpha float64) (value int64, mean float64, windows int, err error)
	// Fire marks the rule as fired for the series in the current window and
	// keeps the window out of the profile. It reports false when any
	// replica already fired it.
	Fire(now time.Time, s Series, rule string) (bool, error)
	// LoadIncident and SaveIncident hold the state of learning.
	LoadIncident() (Incident, error)
	SaveIncident(Incident) error
}

// Learning reports whether a window that started at start may be learned
// under the incident state inc: not while an incident is open, and not if
// it overlapped the last incident.
func (inc Incident) Learning(start time.Time) bool {
	if inc.Open && !start.Add(Window).Before(inc.Since) {
		return false
	}
	if !inc.ResumedAt.IsZero() && !inc.LastSince.IsZero() && start.Before(inc.ResumedAt) && start.Add(Window).After(inc.LastSince) {
		return false
	}
	return true
}

// Detector holds the profiles of one organisation and environment.
type Detector struct {
	shared      Shared
	mu          sync.Mutex
	rules       []Rule
	profiles    map[series]*profile
	incident    Incident
	findings    []Finding
	restricted  map[string]*Restriction // scope/key -> newest
	proposals   map[string]*Proposal
	exempt      func(scope Scope, key string) bool
	seq         int
	alpha       float64
	maxFindings int
}

// New returns a detector with the given rules. exempt names keys the
// automatic reaction never touches (administrators: their rights change only
// through named approvers); it may be nil.
func New(rules []Rule, exempt func(Scope, string) bool) (*Detector, error) {
	for _, r := range rules {
		if err := r.validate(); err != nil {
			return nil, err
		}
	}
	return &Detector{rules: append([]Rule(nil), rules...), profiles: map[series]*profile{}, restricted: map[string]*Restriction{},
		proposals: map[string]*Proposal{}, exempt: exempt, alpha: 0.1, maxFindings: 500}, nil
}

// WithShared makes the detector count, learn and keep its incident state in
// s. Rules, proposals and the latest findings stay with the detector.
func (d *Detector) WithShared(s Shared) *Detector {
	d.shared = s
	return d
}

func (d *Detector) id(prefix string, now time.Time) string {
	d.seq++
	return fmt.Sprintf("%s-%d-%d", prefix, now.Unix(), d.seq)
}

// roll closes the windows that ended before now.
func (d *Detector) roll(p *profile, now time.Time) {
	start := now.Truncate(Window)
	if p.start.IsZero() {
		p.start = start
		return
	}
	if !start.After(p.start) {
		return
	}
	// The window that just ended, then the empty ones in between. Empty
	// windows are part of the profile: an identity that works one minute
	// in ten has a low average, and that is the truth about it.
	gaps := int(start.Sub(p.start)/Window) - 1
	if gaps > 240 {
		gaps = 240
	}
	if !d.incident.Open && !p.tainted {
		p.learn(float64(p.value), d.alpha)
		for i := 0; i < gaps; i++ {
			p.learn(0, d.alpha)
		}
	}
	p.start, p.value, p.fired, p.tainted = start, 0, nil, false
}

func (p *profile) learn(v, alpha float64) {
	if p.windows == 0 {
		p.mean = v
	} else {
		p.mean += alpha * (v - p.mean)
	}
	p.windows++
}

// Observe adds n to a metric of a key and returns the findings this caused.
// A rule fires at most once per key and window.
func (d *Detector) Observe(now time.Time, scope Scope, key, metric string, n int64) []Finding {
	if n <= 0 || key == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shared != nil {
		return d.observeShared(now, Series{scope, key, metric}, n)
	}
	s := series{scope, key, metric}
	p := d.profiles[s]
	if p == nil {
		p = &profile{}
		d.profiles[s] = p
	}
	d.roll(p, now)
	p.value += n
	p.last = now
	var out []Finding
	for _, r := range d.rules {
		if r.Scope != scope || r.Metric != metric || p.fired[r.Name] {
			continue
		}
		threshold := 0.0
		switch {
		case r.Absolute > 0 && p.value >= r.Absolute:
			threshold = float64(r.Absolute)
		case r.Factor > 0 && p.windows >= r.MinWindows && p.value >= r.Floor && float64(p.value) >= r.Factor*p.mean && p.mean > 0:
			threshold = r.Factor * p.mean
		default:
			continue
		}
		if p.fired == nil {
			p.fired = map[string]bool{}
		}
		p.fired[r.Name] = true
		p.tainted = true
		f := Finding{ID: d.id("an", now), At: now, Rule: r.Name, Scope: scope, Key: key, Metric: metric, Value: p.value, Baseline: p.mean, Threshold: threshold}
		if d.exempt == nil || !d.exempt(scope, key) {
			f.Restriction = d.restrict(now, r, scope, key, f.ID)
		} else {
			f.Recommendation = "the key is exempt from automatic reaction; its rights change only through named approvers"
		}
		if !d.incident.Open {
			d.incident = Incident{Open: true, Since: now, Finding: f.ID}
		}
		if wide := d.wide(now, r); wide != "" {
			f.Recommendation = wide
		}
		d.findings = append(d.findings, f)
		if len(d.findings) > d.maxFindings {
			d.findings = d.findings[len(d.findings)-d.maxFindings:]
		}
		out = append(out, f)
	}
	return out
}

// observeShared is Observe with counts and profiles in the shared state.
// The caller holds d.mu.
func (d *Detector) observeShared(now time.Time, s Series, n int64) []Finding {
	value, mean, windows, err := d.shared.Count(now, s, n, d.alpha)
	if err != nil {
		// No count, no finding: the detector never acts on what it could
		// not record.
		return nil
	}
	var out []Finding
	for _, r := range d.rules {
		if r.Scope != s.Scope || r.Metric != s.Metric {
			continue
		}
		threshold := 0.0
		switch {
		case r.Absolute > 0 && value >= r.Absolute:
			threshold = float64(r.Absolute)
		case r.Factor > 0 && windows >= r.MinWindows && value >= r.Floor && float64(value) >= r.Factor*mean && mean > 0:
			threshold = r.Factor * mean
		default:
			continue
		}
		first, err := d.shared.Fire(now, s, r.Name)
		if err != nil || !first {
			continue
		}
		f := Finding{ID: d.id("an", now), At: now, Rule: r.Name, Scope: s.Scope, Key: s.Key, Metric: s.Metric, Value: value, Baseline: mean, Threshold: threshold}
		if d.exempt == nil || !d.exempt(s.Scope, s.Key) {
			f.Restriction = d.restrict(now, r, s.Scope, s.Key, f.ID)
		} else {
			f.Recommendation = "the key is exempt from automatic reaction; its rights change only through named approvers"
		}
		if inc, err := d.shared.LoadIncident(); err == nil && !inc.Open {
			last, at := inc.LastSince, inc.ResumedAt
			inc = Incident{Open: true, Since: now, Finding: f.ID, LastSince: last, ResumedAt: at}
			d.shared.SaveIncident(inc)
		}
		if wide := d.wide(now, r); wide != "" {
			f.Recommendation = wide
		}
		d.findings = append(d.findings, f)
		if len(d.findings) > d.maxFindings {
			d.findings = d.findings[len(d.findings)-d.maxFindings:]
		}
		out = append(out, f)
	}
	return out
}

// wide notices that the same rule has fired for many keys in a short time.
// That is the shape of a distributed attempt, and one key at a time is not
// the answer to it; the answer needs people.
func (d *Detector) wide(now time.Time, r Rule) string {
	keys := map[string]bool{}
	for _, f := range d.findings {
		if f.Rule == r.Name && now.Sub(f.At) <= 10*time.Minute {
			keys[f.Key] = true
		}
	}
	if len(keys)+1 < 10 {
		return ""
	}
	return fmt.Sprintf("rule %s fired for %d keys within ten minutes; consider a wider measure (it needs named approvers and is not taken automatically)", r.Name, len(keys)+1)
}

func (d *Detector) restrict(now time.Time, r Rule, scope Scope, key, finding string) *Restriction {
	dur := time.Duration(r.Minutes) * time.Minute
	if dur > MaxRestriction {
		dur = MaxRestriction
	}
	percent := r.Percent
	if percent < MinPercent {
		percent = MinPercent
	}
	k := string(scope) + "/" + key
	// A harsher or longer restriction replaces a milder one; a restriction
	// is never stacked into something longer than the maximum.
	if cur := d.restricted[k]; cur != nil && cur.Active(now) && cur.Percent <= percent && !cur.Until.Before(now.Add(dur)) {
		c := *cur
		return &c
	}
	res := &Restriction{ID: d.id("rs", now), Scope: scope, Key: key, Percent: percent, From: now, Until: now.Add(dur), Rule: r.Name, Finding: finding}
	d.restricted[k] = res
	c := *res
	return &c
}

// Restriction returns the restriction of a key in force at now.
func (d *Detector) Restriction(now time.Time, scope Scope, key string) (Restriction, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r := d.restricted[string(scope)+"/"+key]
	if r == nil || !r.Active(now) {
		return Restriction{}, false
	}
	return *r, true
}

// Restrictions lists what is in force at now.
func (d *Detector) Restrictions(now time.Time) []Restriction {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []Restriction
	for k, r := range d.restricted {
		if !r.Active(now) {
			if now.Sub(r.Until) > time.Hour {
				delete(d.restricted, k)
			}
			continue
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lift ends a restriction early.
func (d *Detector) Lift(id, by string) (Restriction, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if by == "" {
		return Restriction{}, errors.New("anomaly: lifting needs a name")
	}
	for _, r := range d.restricted {
		if r.ID == id {
			if r.LiftedBy == "" {
				r.LiftedBy = by
			}
			return *r, nil
		}
	}
	return Restriction{}, ErrNotFound
}

// ErrNotFound is returned for unknown restrictions and proposals.
var ErrNotFound = errors.New("anomaly: not found")

// ErrSamePerson is returned when the proposer confirms their own change.
var ErrSamePerson = errors.New("anomaly: a rule change is confirmed by a second person")

// Incident returns the state of learning.
func (d *Detector) Incident() Incident {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shared != nil {
		if inc, err := d.shared.LoadIncident(); err == nil {
			return inc
		}
	}
	return d.incident
}

// Freeze stops learning (an operator declares an incident).
func (d *Detector) Freeze(now time.Time, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.shared != nil {
		inc, err := d.shared.LoadIncident()
		if err == nil && !inc.Open {
			d.shared.SaveIncident(Incident{Open: true, Since: now, Finding: reason, LastSince: inc.LastSince, ResumedAt: inc.ResumedAt})
		}
		return
	}
	if !d.incident.Open {
		d.incident = Incident{Open: true, Since: now, Finding: reason}
	}
}

// Resume lets learning continue. The windows that passed during the incident
// are not learned afterwards either.
func (d *Detector) Resume(now time.Time, by string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if by == "" {
		return errors.New("anomaly: resuming needs a name")
	}
	if d.shared != nil {
		inc, err := d.shared.LoadIncident()
		if err != nil {
			return err
		}
		// Windows that overlapped the incident are skipped by Learning.
		return d.shared.SaveIncident(Incident{ResumedBy: by, ResumedAt: now, LastSince: inc.Since})
	}
	for _, p := range d.profiles {
		// What is in flight belongs to the incident.
		p.tainted = true
		if s := now.Truncate(Window); s.After(p.start) {
			p.start, p.value, p.fired = s, 0, nil
		}
	}
	d.incident = Incident{ResumedBy: by, ResumedAt: now}
	return nil
}

// Findings returns the newest findings, newest first.
func (d *Detector) Findings(limit int) []Finding {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Finding, 0, limit)
	for i := len(d.findings) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, d.findings[i])
	}
	return out
}

// SetRules replaces the rules in force (a rule set confirmed elsewhere).
func (d *Detector) SetRules(rules []Rule) error {
	for _, r := range rules {
		if err := r.validate(); err != nil {
			return err
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rules = append([]Rule(nil), rules...)
	return nil
}

// Rules returns the rules in force.
func (d *Detector) Rules() []Rule {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Rule(nil), d.rules...)
}

// Propose records a new rule set. Nothing changes until Confirm.
func (d *Detector) Propose(now time.Time, rules []Rule, by, reason string) (Proposal, error) {
	if by == "" || strings.TrimSpace(reason) == "" {
		return Proposal{}, errors.New("anomaly: a proposal needs a name and a reason")
	}
	if len(rules) == 0 {
		return Proposal{}, errors.New("anomaly: a proposal needs at least one rule")
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if err := r.validate(); err != nil {
			return Proposal{}, err
		}
		if seen[r.Name] {
			return Proposal{}, fmt.Errorf("anomaly: rule %s appears twice", r.Name)
		}
		seen[r.Name] = true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	p := &Proposal{ID: d.id("rp", now), Rules: append([]Rule(nil), rules...), ProposedBy: by, Reason: reason, At: now}
	d.proposals[p.ID] = p
	return *p, nil
}

// Proposals lists the pending rule changes.
func (d *Detector) Proposals() []Proposal {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Proposal, 0, len(d.proposals))
	for _, p := range d.proposals {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Confirm puts a proposed rule set in force. The proposer cannot confirm.
func (d *Detector) Confirm(id, by string) (Proposal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.proposals[id]
	if p == nil {
		return Proposal{}, ErrNotFound
	}
	if by == "" || by == p.ProposedBy {
		return Proposal{}, ErrSamePerson
	}
	d.rules = append([]Rule(nil), p.Rules...)
	delete(d.proposals, id)
	return *p, nil
}

// Forget drops profiles that have not been seen for a long time.
func (d *Detector) Forget(now time.Time, idle time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for s, p := range d.profiles {
		if now.Sub(p.last) > idle {
			delete(d.profiles, s)
		}
	}
}
