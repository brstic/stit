// Package exposure answers the product's central question: what can an
// attacker still do after completely taking over exactly this service, in
// this version of the system, with the rights of a specific user?
//
// The answer is computed from approved configuration and local telemetry
// only - it never attacks the network. It is a directed graph walk from the
// identity of the workload over the flows policy allows to the resources at
// the end, and it keeps three things separate: what is confirmed, what is
// possible but depends on application logic STIT cannot see, and what is
// simply unknown. Unknown stays visible.
package exposure

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/policy"
)

// Scenarios.
const (
	ScenarioProcessTakeover = "process-takeover"
	ScenarioStolenAccount   = "stolen-account"
)

// Evidence claims.
const (
	// Path claims: the service cannot be reached around the connector over
	// IPv4, over IPv6, and from another host of its private segment. Each is
	// proven separately; a path nobody tested proves nothing.
	ClaimPathIPv4          = "path-closed:ipv4"
	ClaimPathIPv6          = "path-closed:ipv6"
	ClaimPathSegment       = "path-closed:segment"
	ClaimSandboxIsolation  = "sandbox-isolation"
	ClaimRecoveryTest      = "recovery-test"
	ClaimIndependentReview = "independent-review"
)

// ClaimPath builds a path claim.
func ClaimPath(kind string) string { return "path-closed:" + kind }

// Evidence is a recorded proof about one subject. It is only valid for the
// exact system it was collected on.
type Evidence struct {
	Subject     string    `json:"subject"` // service or workload name
	Claim       string    `json:"claim"`
	Passed      bool      `json:"passed"`
	Active      bool      `json:"active"`
	PolicyHash  string    `json:"policyHash"`
	ImageDigest string    `json:"imageDigest,omitempty"`
	Network     string    `json:"network,omitempty"` // fingerprint of the network layout
	Source      string    `json:"source"`
	Reference   string    `json:"reference,omitempty"`
	CollectedAt time.Time `json:"collectedAt"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Detail      string    `json:"detail,omitempty"`
}

// Finding is something discovered that contradicts or is missing from policy.
type Finding struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // direct-listener, unapproved-dependency, unverified-segment
	Subject  string    `json:"subject"`
	Detail   string    `json:"detail"`
	Severity string    `json:"severity"`
	SeenAt   time.Time `json:"seenAt"`
}

// Input is everything the computation looks at.
type Input struct {
	Set        *policy.Set
	Revision   int64
	PolicyHash string
	Evidence   []Evidence
	Findings   []Finding
	// Sites that have reported inventory. A site without any is unverified.
	InventoriedSites map[string]bool
	Now              time.Time
}

// Hop is one edge of a path.
type Hop struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Via    string `json:"via"` // holds, operation, egress, access, listener
	Detail string `json:"detail,omitempty"`
}

// Bound is the maximum volume of damage along a path.
type Bound struct {
	MaxRows      int      `json:"maxRows,omitempty"`
	Fields       []string `json:"fields,omitempty"`
	PerPrincipal int64    `json:"perPrincipalPerMinute,omitempty"`
	PerTenant    int64    `json:"perTenantPerMinute,omitempty"`
	MaxAmount    int64    `json:"maxAmount,omitempty"`
	AmountPerDay int64    `json:"amountPerDay,omitempty"`
	SessionSecs  int      `json:"sessionSeconds,omitempty"`
	Unbounded    bool     `json:"unbounded,omitempty"`
	Summary      string   `json:"summary"`
}

// Path is one way from the compromised identity to a resource.
type Path struct {
	Target    string   `json:"target"`
	Kind      string   `json:"kind"` // data, secret, service, external, files
	Access    []string `json:"access"`
	Scope     string   `json:"scope"`
	Hops      []Hop    `json:"hops"`
	Bound     Bound    `json:"bound"`
	GrantedBy []string `json:"grantedBy"`
	// Confirmed is false for a path that is possible but depends on
	// conditions STIT cannot verify (application logic, a second factor).
	Confirmed bool   `json:"confirmed"`
	Condition string `json:"condition,omitempty"`
	Severity  string `json:"severity"`
}

// Unknown is a link that could not be evaluated.
type Unknown struct {
	What    string `json:"what"`
	Why     string `json:"why"`
	Resolve string `json:"resolve"`
}

// Check is one requirement of a coverage level.
type Check struct {
	Level  int    `json:"level"`
	Name   string `json:"name"`
	Status string `json:"status"` // ok, missing, stale, unknown
	Detail string `json:"detail,omitempty"`
}

// Coverage is the protection level of one service.
type Coverage struct {
	Level       int       `json:"level"`
	Name        string    `json:"name"`
	Checks      []Check   `json:"checks"`
	Residual    string    `json:"residual"`
	EvidenceAge string    `json:"evidenceAge,omitempty"`
	OldestProof time.Time `json:"oldestProof,omitempty"`
}

// Report is the answer for one service and scenario.
type Report struct {
	Service    string    `json:"service"`
	Workload   string    `json:"workload,omitempty"`
	Scenario   string    `json:"scenario"`
	Principal  string    `json:"principal,omitempty"`
	Revision   int64     `json:"revision"`
	PolicyHash string    `json:"policyHash"`
	Coverage   Coverage  `json:"coverage"`
	Paths      []Path    `json:"paths"`
	Unknown    []Unknown `json:"unknown"`
	Worst      string    `json:"worst"`
	CutOff     string    `json:"cutOff"`
}

var levelNames = [...]string{"Evidentiran", "Privatni pristup", "Ograničeno izvršavanje", "Posredovane operacije", "Potvrđena otpornost"}

var residuals = [...]string{
	"Sav postojeći pristup",
	"Zloupotreba legitimne sesije",
	"Krađa podataka koje proces legitimno vidi",
	"Zloupotreba odobrene operacije do definisanog limita",
	"Rizici pouzdanih komponenti, legitimnih ovlašćenja i novih grešaka",
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func kindOf(resource string) string {
	switch {
	case strings.HasPrefix(resource, "key:"), strings.HasPrefix(resource, "secret:"):
		return "secret"
	case strings.HasPrefix(resource, "db:"), strings.HasPrefix(resource, "object:"), strings.HasPrefix(resource, "broker:"):
		return "data"
	case strings.HasPrefix(resource, "files:"):
		return "files"
	}
	return "data"
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func holdingSeverity(h policy.Holding) string {
	wide := h.Scope == "all"
	powerful := has(h.Access, "write") || has(h.Access, "admin") || has(h.Access, "sign") || has(h.Access, "execute")
	switch {
	case kindOf(h.Resource) == "secret":
		return "critical"
	case wide && powerful:
		return "critical"
	case wide:
		return "high"
	case h.Scope == "tenant" && powerful:
		return "high"
	case h.Scope == "tenant":
		return "medium"
	}
	return "low"
}

// Compute builds the report for a service.
func Compute(in Input, service, scenario, principal string) (*Report, error) {
	svc, ok := in.Set.Services[service]
	workloadName := ""
	if ok {
		workloadName = svc.Spec.Workload
	} else if _, isWorkload := in.Set.Workloads[service]; isWorkload {
		workloadName = service
	} else {
		return nil, fmt.Errorf("exposure: %q is not a service or workload of this revision", service)
	}
	if scenario == "" {
		scenario = ScenarioProcessTakeover
	}
	r := &Report{Service: service, Workload: workloadName, Scenario: scenario, Principal: principal, Revision: in.Revision, PolicyHash: in.PolicyHash,
		Paths: []Path{}, Unknown: []Unknown{}}
	r.Coverage = CoverageOf(in, service)

	switch scenario {
	case ScenarioProcessTakeover:
		if workloadName == "" {
			r.Unknown = append(r.Unknown, Unknown{
				What: "process behind " + service, Why: "the service names no workload, so its process, rights and containment are not described",
				Resolve: "declare a Workload and reference it from the Service",
			})
		} else {
			processTakeover(in, r, workloadName, principal)
		}
	case ScenarioStolenAccount:
		stolenAccount(in, r, principal)
	default:
		return nil, fmt.Errorf("exposure: unknown scenario %q", scenario)
	}
	unknowns(in, r, service, workloadName)

	sort.SliceStable(r.Paths, func(i, j int) bool {
		if a, b := severityRank(r.Paths[i].Severity), severityRank(r.Paths[j].Severity); a != b {
			return a > b
		}
		return r.Paths[i].Target < r.Paths[j].Target
	})
	r.Worst = "Nema potvrđenog puta do resursa u proverenom obuhvatu."
	for _, p := range r.Paths {
		if p.Confirmed {
			r.Worst = fmt.Sprintf("%s nad %s (%s) — %s", strings.Join(p.Access, "+"), p.Target, p.Scope, p.Bound.Summary)
			break
		}
	}
	critical := ok && svc.Spec.Critical
	r.CutOff = "Opoziv: p99 do 10 s pri zdravoj vezi. Bez kontrolne veze obična pravila važe do isteka paketa (15 min)."
	if critical {
		r.CutOff = "Opoziv: p99 do 10 s pri zdravoj vezi. Kritičan servis: najviše 60 s do suspenzije kada kontrolna veza nestane."
	}
	return r, nil
}

func processTakeover(in Input, r *Report, workload, principal string) {
	w := in.Set.Workloads[workload]
	node := "workload:" + workload
	for _, h := range w.Spec.Holds {
		if h.Via != "direct" {
			continue // brokered rights are described by the operations below
		}
		summary := "bez ograničenja obima"
		switch h.Scope {
		case "tenant":
			summary = "svi objekti jedne organizacije"
		case "object":
			summary = "pojedinačni objekat"
		}
		r.Paths = append(r.Paths, Path{
			Target: h.Resource, Kind: kindOf(h.Resource), Access: h.Access, Scope: h.Scope,
			Hops:      []Hop{{From: node, To: h.Resource, Via: "holds", Detail: h.Note}},
			Bound:     Bound{Unbounded: h.Scope == "all", Summary: summary},
			GrantedBy: []string{"Workload/" + workload + " holds"},
			Confirmed: true, Severity: holdingSeverity(h),
		})
	}
	for _, o := range in.Set.OperationsFor(workload) {
		if principal != "" && o.Spec.Principal != principal {
			continue
		}
		if in.Set.FirstDeny(policy.DenyQuery{Principals: []string{o.Spec.Principal}, Workload: workload, Operation: o.Spec.Operation, Resource: o.Spec.Resource}) != nil {
			continue
		}
		cost := int64(o.Spec.Budgets.Cost)
		if cost < 1 {
			cost = 1
		}
		b := Bound{
			MaxRows: o.Spec.Result.MaxRows, Fields: o.Spec.Result.Fields,
			PerPrincipal: int64(o.Spec.Budgets.PrincipalPerMinute) / cost, PerTenant: int64(o.Spec.Budgets.TenantPerMinute) / cost,
			MaxAmount: o.Spec.Limits.MaxAmount, AmountPerDay: o.Spec.Limits.TenantAmountPerDay,
		}
		parts := []string{fmt.Sprintf("najviše %d/min po korisniku, %d/min za organizaciju", b.PerPrincipal, b.PerTenant)}
		if b.MaxRows > 0 {
			parts = append(parts, fmt.Sprintf("do %d redova, polja: %s", b.MaxRows, strings.Join(b.Fields, ", ")))
		}
		if b.MaxAmount > 0 {
			parts = append(parts, fmt.Sprintf("iznos do %d po operaciji", b.MaxAmount))
		}
		if b.AmountPerDay > 0 {
			parts = append(parts, fmt.Sprintf("ukupno %d dnevno", b.AmountPerDay))
		}
		if o.Spec.Binding {
			parts = append(parts, "jedna obaveza po nameri")
		}
		b.Summary = strings.Join(parts, "; ")
		scope, sev := "tenant", "medium"
		for _, c := range o.Spec.Checks {
			if c == policy.CheckOwner {
				scope, sev = "object", "low"
			}
		}
		if o.Spec.Binding && sev == "low" {
			sev = "medium"
		}
		access := []string{"execute"}
		if strings.HasSuffix(o.Spec.Operation, ".read") || strings.HasSuffix(o.Spec.Operation, ".search") || strings.HasSuffix(o.Spec.Operation, ".list") {
			access = []string{"read"}
		}
		r.Paths = append(r.Paths, Path{
			Target: o.Spec.Resource + " via " + o.Spec.Grant.Audience, Kind: "data", Access: access, Scope: scope,
			Hops: []Hop{
				{From: node, To: "broker:" + o.Spec.Grant.Audience, Via: "operation", Detail: o.Spec.Operation + " as " + o.Spec.Principal},
				{From: "broker:" + o.Spec.Grant.Audience, To: o.Spec.Resource, Via: "operation", Detail: strings.Join(o.Spec.Checks, ", ")},
			},
			Bound: b, GrantedBy: []string{"OperationPolicy/" + o.Metadata.Name},
			// The attacker can only act for users whose requests are passing
			// through the process right now.
			Confirmed: true, Condition: "samo u ime korisnika čiji zahtevi upravo prolaze kroz proces",
			Severity: sev,
		})
	}
	if eg, ok := in.Set.Egress[workload]; ok {
		for _, rule := range eg.Spec.Allow {
			if rule.Service != "" {
				svc := in.Set.Services[rule.Service]
				if svc == nil {
					continue
				}
				// A broker reached through declared operations is already
				// described; anything else is a network path to a service.
				brokered := false
				for _, o := range in.Set.OperationsFor(workload) {
					brokered = brokered || o.Spec.Grant.Audience == rule.Service
				}
				if brokered {
					continue
				}
				sev := "medium"
				if svc.Spec.Critical || svc.Spec.Classification == "restricted" {
					sev = "high"
				}
				r.Paths = append(r.Paths, Path{
					Target: "service:" + rule.Service, Kind: "service", Access: []string{"connect"}, Scope: "all",
					Hops:      []Hop{{From: node, To: "service:" + rule.Service, Via: "egress", Detail: svc.Spec.Protocol + " " + svc.Spec.Destination}},
					Bound:     Bound{Unbounded: true, Summary: "mrežni pristup servisu; prava zavise od protokola i kredencijala procesa"},
					GrantedBy: []string{"EgressPolicy/" + eg.Metadata.Name},
					Confirmed: false, Condition: "šta se može uraditi zavisi od logike servisa " + rule.Service,
					Severity: sev,
				})
				continue
			}
			sev, cond := "medium", ""
			summary := "novi izlazni tok ka " + rule.Host
			if rule.PerMinute > 0 {
				summary += fmt.Sprintf(", najviše %d/min", rule.PerMinute)
			}
			if len(rule.Paths) > 0 {
				summary += ", putanje: " + strings.Join(rule.Paths, ", ")
				cond = "ograničenje metode i putanje važi samo kroz aplikativni posrednik"
				sev = "low"
			} else {
				sev = "high"
				summary += "; bez kontrole metode i putanje ovo je opšti kanal za iznošenje podataka"
			}
			r.Paths = append(r.Paths, Path{
				Target: "external:" + rule.Host, Kind: "external", Access: []string{"send"}, Scope: "all",
				Hops:      []Hop{{From: node, To: "external:" + rule.Host, Via: "egress", Detail: rule.Purpose}},
				Bound:     Bound{Summary: summary, Unbounded: rule.PerMinute == 0},
				GrantedBy: []string{"EgressPolicy/" + eg.Metadata.Name},
				Confirmed: true, Condition: cond, Severity: sev,
			})
		}
	}
	// Responses over legitimate sessions always remain a channel.
	for _, rp := range in.Set.Routes {
		if rp.Spec.Workload != workload {
			continue
		}
		r.Paths = append(r.Paths, Path{
			Target: "responses:" + strings.Join(rp.Spec.Hosts, ","), Kind: "external", Access: []string{"send"}, Scope: "object",
			Hops:      []Hop{{From: node, To: "client", Via: "listener", Detail: "odgovori na legitimne zahteve"}},
			Bound:     Bound{Summary: "sve što proces legitimno vidi može vratiti kroz dozvoljen odgovor; veličina odgovora je ograničena"},
			GrantedBy: []string{"RoutePolicy/" + rp.Metadata.Name},
			Confirmed: true, Condition: "ograničiti skup kolona i objekata pre ulaska u proces", Severity: "low",
		})
	}
}

func stolenAccount(in Input, r *Report, principal string) {
	if principal == "" {
		r.Unknown = append(r.Unknown, Unknown{What: "principal", Why: "scenario stolen-account needs the principal whose account is stolen", Resolve: "pass ?principal=group:dba or user:<id>"})
		return
	}
	for _, a := range in.Set.Access {
		if !has(a.Spec.Principals, principal) {
			continue
		}
		svc := in.Set.Services[a.Spec.Service]
		if svc == nil {
			continue
		}
		if in.Set.FirstDeny(policy.DenyQuery{Principals: []string{principal}, Service: a.Spec.Service, Operation: "connect"}) != nil {
			continue
		}
		p := Path{
			Target: "service:" + a.Spec.Service, Kind: "service", Access: []string{"connect"}, Scope: "all",
			Hops:      []Hop{{From: principal, To: "service:" + a.Spec.Service, Via: "access", Detail: svc.Spec.Protocol + " tunel, sesija do " + fmt.Sprint(a.Spec.MaxSessionSeconds) + " s"}},
			Bound:     Bound{SessionSecs: a.Spec.MaxSessionSeconds, Summary: fmt.Sprintf("sva prava naloga na servisu %s tokom najviše %d s", a.Spec.Service, a.Spec.MaxSessionSeconds)},
			GrantedBy: []string{"AccessPolicy/" + a.Metadata.Name},
			Confirmed: true, Severity: "high",
		}
		if svc.Spec.Critical {
			p.Severity = "critical"
		}
		if a.Spec.RequireDevice {
			p.Confirmed = false
			p.Condition = "lozinka nije dovoljna: potreban je i registrovan uređaj korisnika"
			p.Severity = "medium"
		}
		r.Paths = append(r.Paths, p)
	}
}

func unknowns(in Input, r *Report, service, workload string) {
	for _, f := range in.Findings {
		if f.Subject != service && f.Subject != workload {
			continue
		}
		switch f.Kind {
		case "unapproved-dependency":
			r.Unknown = append(r.Unknown, Unknown{What: f.Detail, Why: "zavisnost je uočena u saobraćaju ali nije odobrena; naučena zavisnost nema automatsku dozvolu", Resolve: "vlasnik je odobrava kroz EgressPolicy ili je uklanja"})
		case "direct-listener":
			r.Paths = append(r.Paths, Path{
				Target: "service:" + service, Kind: "service", Access: []string{"connect"}, Scope: "all",
				Hops:      []Hop{{From: "network", To: "service:" + service, Via: "listener", Detail: f.Detail}},
				Bound:     Bound{Unbounded: true, Summary: "direktan mrežni put mimo konektora"},
				GrantedBy: []string{"Finding/" + f.ID}, Confirmed: false, Condition: "zavisi od firewall pravila segmenta koja STIT ne vidi", Severity: "high",
			})
		default:
			r.Unknown = append(r.Unknown, Unknown{What: f.Detail, Why: f.Kind, Resolve: "proveriti i evidentirati"})
		}
	}
	site := ""
	if s, ok := in.Set.Services[service]; ok {
		site = s.Spec.Site
	} else if w, ok := in.Set.Workloads[workload]; ok {
		site = w.Spec.Site
	}
	if site != "" && !in.InventoriedSites[site] {
		r.Unknown = append(r.Unknown, Unknown{
			What: "mrežni putevi lokacije " + site, Why: "nijedan agent sa ove lokacije nije prijavio inventar; IPv4, IPv6, lokalni soketi i objavljeni portovi nisu provereni",
			Resolve: "pokrenuti agenta u režimu čitanja na lokaciji i potvrditi mrežne putanje",
		})
	}
	if workload != "" {
		if e := validEvidence(in, workload, ClaimSandboxIsolation, in.Set.Workloads[workload].Spec.ImageDigest); e == nil {
			r.Unknown = append(r.Unknown, Unknown{
				What: "izolacija procesa " + workload, Why: "nema važećeg dokaza da deklarisani profil zaista važi za ovu verziju image-a i politike",
				Resolve: "agent pokreće probe iz profila i prijavljuje dokaz",
			})
		}
	}
}

// validEvidence returns the newest passing, unexpired evidence that matches
// the current policy hash and (when given) image digest - unless a source's
// latest word on the claim is that it does not hold. An older success never
// outlives a newer failure: a path found open today is open, whatever a probe
// said last week. Evidence submitted by people counts as one source, so a
// later submission supersedes an earlier one; every instance is a source of
// its own, because each sees a different host.
func validEvidence(in Input, subject, claim, image string) *Evidence {
	latest := map[string]*Evidence{}
	for i := range in.Evidence {
		e := &in.Evidence[i]
		if e.Subject != subject || e.Claim != claim || !fresh(in, e, image) {
			continue
		}
		src := e.Source
		if strings.HasPrefix(src, "submitted:") {
			src = "submitted"
		}
		if cur := latest[src]; cur == nil || e.CollectedAt.After(cur.CollectedAt) {
			latest[src] = e
		}
	}
	var best *Evidence
	for _, e := range latest {
		if !e.Passed {
			return nil
		}
		if best == nil || e.CollectedAt.After(best.CollectedAt) {
			best = e
		}
	}
	return best
}

func fresh(in Input, e *Evidence, image string) bool {
	if strings.HasPrefix(e.Claim, "path-closed:") {
		// Evidence about network paths is tied to the network layout of the
		// service, not to unrelated policy changes.
		svc, ok := in.Set.Services[e.Subject]
		if !ok || e.Network != NetworkFingerprint(svc) {
			return false
		}
		return e.ExpiresAt.IsZero() || in.Now.Before(e.ExpiresAt)
	}
	if e.PolicyHash != in.PolicyHash {
		return false
	}
	if image != "" && e.ImageDigest != image {
		return false
	}
	return e.ExpiresAt.IsZero() || in.Now.Before(e.ExpiresAt)
}

// evidenceStatus distinguishes missing, stale (existed for another version)
// and failed evidence.
func evidenceStatus(in Input, subject, claim, image string) (string, string, time.Time) {
	if e := validEvidence(in, subject, claim, image); e != nil {
		return "ok", e.Source, e.CollectedAt
	}
	for i := range in.Evidence {
		e := &in.Evidence[i]
		if e.Subject != subject || e.Claim != claim {
			continue
		}
		if !fresh(in, e, image) {
			return "stale", "dokaz postoji, ali za drugu verziju politike, image-a ili mreže, ili je istekao", time.Time{}
		}
		if !e.Passed {
			return "missing", "poslednja provera nije prošla: " + e.Detail, time.Time{}
		}
	}
	return "unknown", "nema dokaza", time.Time{}
}

// CoverageOf computes the protection level of a service (specification §1.1).
// A level is reached only when every requirement of it and of all lower
// levels has valid evidence; a running agent by itself raises nothing.
func CoverageOf(in Input, service string) Coverage {
	c := Coverage{}
	add := func(level int, name, status, detail string) bool {
		c.Checks = append(c.Checks, Check{Level: level, Name: name, Status: status, Detail: detail})
		return status == "ok"
	}
	var oldest time.Time
	note := func(t time.Time) {
		if !t.IsZero() && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	svc, isService := in.Set.Services[service]
	var w *policy.Workload
	if isService && svc.Spec.Workload != "" {
		w = in.Set.Workloads[svc.Spec.Workload]
	} else if !isService {
		w = in.Set.Workloads[service]
	}
	owner := ""
	if isService {
		owner = svc.Spec.Owner
	} else if w != nil {
		owner = w.Spec.Owner
	}
	l0 := add(0, "Poznat vlasnik", map[bool]string{true: "ok", false: "missing"}[owner != ""], owner)

	// Level 1: private access, or - for a public service - the verified proxy.
	l1 := l0
	if isService && svc.Spec.Exposure == "private" {
		for _, pc := range []struct{ claim, name string }{
			{ClaimPathIPv4, "Zatvoren direktan put — IPv4"}, {ClaimPathIPv6, "Zatvoren direktan put — IPv6"}, {ClaimPathSegment, "Zatvoren direktan put — privatni segment"},
		} {
			st, detail, at := evidenceStatus(in, service, pc.claim, "")
			note(at)
			l1 = add(1, pc.name, st, detail) && l1
		}
		pols := in.Set.AccessFor(service)
		l1 = add(1, "Identitet na ulazu", map[bool]string{true: "ok", false: "missing"}[len(pols) > 0], fmt.Sprintf("%d AccessPolicy", len(pols))) && l1
		bounded := len(pols) > 0
		for _, p := range pols {
			bounded = bounded && p.Spec.MaxSessionSeconds > 0
		}
		l1 = add(1, "Ograničenje trajanja", map[bool]string{true: "ok", false: "missing"}[bounded], "") && l1
	} else if isService {
		routed := false
		for _, rp := range in.Set.Routes {
			routed = routed || rp.Spec.Workload == svc.Spec.Workload
		}
		l1 = add(1, "Verifikovan javni proxy (RoutePolicy)", map[bool]string{true: "ok", false: "missing"}[routed], "") && l1
	}

	// Level 2: restricted execution.
	l2 := l1
	if w == nil {
		l2 = add(2, "Deklarisan proces (Workload)", "unknown", "servis ne imenuje workload") && l2
	} else {
		name := w.Metadata.Name
		st, detail, at := evidenceStatus(in, name, ClaimSandboxIsolation, w.Spec.ImageDigest)
		note(at)
		l2 = add(2, "Odvojeni proces: fajlovi, tajne i resursi", st, detail) && l2
		_, hasEgress := in.Set.Egress[name]
		l2 = add(2, "Kontrola izlaza", map[bool]string{true: "ok", false: "missing"}[hasEgress], "") && l2
	}

	// Level 3: brokered operations and no parallel direct access.
	l3 := l2
	if w != nil {
		direct := []string{}
		for _, h := range w.Spec.Holds {
			if h.Via == "direct" && h.Scope != "object" && kindOf(h.Resource) != "files" {
				direct = append(direct, h.Resource)
			}
			if h.Via == "direct" && kindOf(h.Resource) == "secret" {
				direct = append(direct, h.Resource)
			}
		}
		ops := in.Set.OperationsFor(w.Metadata.Name)
		brokered := "ok"
		detail := fmt.Sprintf("%d imenovanih operacija", len(ops))
		if len(ops) == 0 {
			brokered, detail = "missing", "nijedna osetljiva radnja ne ide kroz posrednika"
		}
		l3 = add(3, "Nezavisna provera osetljivih radnji", brokered, detail) && l3
		st := "ok"
		d := ""
		if len(direct) > 0 {
			st, d = "missing", "proces i dalje direktno drži: "+strings.Join(direct, ", ")
		}
		l3 = add(3, "Bez paralelnog direktnog pristupa", st, d) && l3
	} else {
		l3 = false
	}

	// Level 4: confirmed resilience.
	l4 := l3
	subject := service
	for _, claim := range []struct{ id, name string }{{ClaimRecoveryTest, "Uspešan test oporavka"}, {ClaimIndependentReview, "Nezavisna revizija ove verzije"}} {
		image := ""
		if w != nil && claim.id == ClaimIndependentReview {
			image = w.Spec.ImageDigest
		}
		st, detail, at := evidenceStatus(in, subject, claim.id, image)
		note(at)
		l4 = add(4, claim.name, st, detail) && l4
	}

	switch {
	case l4:
		c.Level = 4
	case l3:
		c.Level = 3
	case l2:
		c.Level = 2
	case l1 && (isService):
		c.Level = 1
	default:
		c.Level = 0
	}
	c.Name = levelNames[c.Level]
	c.Residual = residuals[c.Level]
	if !oldest.IsZero() {
		c.OldestProof = oldest
		c.EvidenceAge = in.Now.Sub(oldest).Round(time.Second).String()
	}
	return c
}

// NetworkFingerprint summarises the parts of policy that describe the network
// layout of a service, so evidence about closed paths can be invalidated when
// they change.
func NetworkFingerprint(svc *policy.Service) string {
	return svc.Spec.Site + "|" + svc.Spec.Protocol + "|" + svc.Spec.Destination + "|" + svc.Spec.Exposure
}
