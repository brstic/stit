package control

import (
	"encoding/json"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/simulate"
	"github.com/brstic/stit/internal/store"
	"github.com/brstic/stit/internal/timing"
)

// Document kinds. Environment scoped documents use "<environment>/<id>".
const (
	kindDraft      = "draft"
	kindManagement = "management"
	kindRollout    = "rollout"
	kindRelease    = "release"
	kindInstance   = "instance"
	kindBundle     = "bundle"
	kindCounter    = "counter"
	kindDevice     = "device"
	kindSession    = "session"
	kindDelegation = "delegation"
	kindEvidence   = "evidence"
	kindFinding    = "finding"
	kindIncident   = "incident"
	kindApproval   = "approval-signature"
	kindFrozen     = "frozen-service"
)

// PolicyRef names a policy revision.
type PolicyRef = compile.PolicyRef

// Rollout is the release state of one environment.
type Rollout struct {
	Stable    *PolicyRef `json:"stable,omitempty"`
	Candidate *PolicyRef `json:"candidate,omitempty"`
	ReleaseID string     `json:"releaseId,omitempty"`
}

// Release states.
const (
	StateRolling   = "rolling"
	StateCompleted = "completed"
	StateHalted    = "halted"
)

// Release is one staged rollout.
type Release struct {
	ID          string     `json:"id"`
	Environment string     `json:"environment"`
	Policy      PolicyRef  `json:"policy"`
	Previous    *PolicyRef `json:"previous,omitempty"`
	RollbackOf  int64      `json:"rollbackOf,omitempty"`
	State       string     `json:"state"`
	Stages      []int      `json:"stages"`
	Stage       int        `json:"stage"`
	StageSince  time.Time  `json:"stageSince"`
	Reason      string     `json:"reason,omitempty"`
	Note        string     `json:"note,omitempty"`
	CreatedBy   string     `json:"createdBy"`
	CreatedAt   time.Time  `json:"createdAt"`
	FinishedAt  *time.Time `json:"finishedAt,omitempty"`
}

// Percent is the share of instances the current stage targets.
func (r *Release) Percent() int {
	if r.Stage >= len(r.Stages) {
		return 100
	}
	return r.Stages[r.Stage]
}

// Issued describes the last bundle handed to an instance.
type Issued struct {
	Revision int64     `json:"revision"`
	Hash     string    `json:"hash"`
	Policy   PolicyRef `json:"policy"`
	Target   string    `json:"target"`
	At       time.Time `json:"at"`
	NotAfter time.Time `json:"notAfter"`
	// Epoch is the revocation epoch the bundle carried.
	Epoch int64 `json:"epoch"`
}

// Instance is an enforcement point known to the control plane.
type Instance struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Site        string    `json:"site,omitempty"`
	Environment string    `json:"environment"`
	Identity    string    `json:"identity"`
	Version     string    `json:"version"`
	FirstSeen   time.Time `json:"firstSeen"`
	LastSeen    time.Time `json:"lastSeen"`
	// Reported by the instance.
	Revision        int64  `json:"revision"`
	BundleHash      string `json:"bundleHash,omitempty"`
	RevocationEpoch int64  `json:"revocationEpoch"`

	Issued *Issued     `json:"issued,omitempty"`
	Ack    *bundle.Ack `json:"ack,omitempty"`
	// Active is the policy of the last bundle the instance confirmed.
	Active *PolicyRef `json:"active,omitempty"`

	// ClockSkew is how far the instance's clock is ahead, in seconds.
	ClockSkew int64 `json:"clockSkew,omitempty"`

	Events    audit.Tracker `json:"events"`
	EventGaps int           `json:"eventGaps"`
	// Outcomes counts the events the instance reported under the policy it
	// applies now: the rollout compares candidate and stable instances.
	// OutcomesBefore are its counts under the policy before that.
	Outcomes       Outcomes `json:"outcomes"`
	OutcomesBefore Outcomes `json:"outcomesBefore"`
	// Latency is how long the instance's decisions take under that policy,
	// LatencyBefore how long they took under the one before it.
	Latency       timing.Counts `json:"latency,omitempty"`
	LatencyBefore timing.Counts `json:"latencyBefore,omitempty"`
	// Answers is how the applications behind a gateway answered under that
	// policy, AnswersBefore under the one before it.
	Answers       Answers `json:"answers"`
	AnswersBefore Answers `json:"answersBefore"`

	Inventory json.RawMessage `json:"inventory,omitempty"`
	Order     uint32          `json:"order"`
}

// Answers are the response times of applications, and how many of the
// responses were server errors or did not come.
type Answers struct {
	Counts timing.Counts `json:"counts,omitempty"`
	Failed int64         `json:"failed,omitempty"`
}

func (a Answers) plus(o Answers) Answers {
	return Answers{Counts: a.Counts.Plus(o.Counts), Failed: a.Failed + o.Failed}
}

// Outcomes are an instance's event counts under one policy.
type Outcomes struct {
	Policy string `json:"policy,omitempty"`
	Events int64  `json:"events"`
	Denied int64  `json:"denied"`
}

func instanceOrder(name string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(name))
	return h.Sum32()
}

// Device is a registered client key of a user.
type Device struct {
	ID        string    `json:"id"` // key thumbprint
	Subject   string    `json:"subject"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
}

// Session is access to a private service.
type Session struct {
	ID          string     `json:"id"`
	Environment string     `json:"environment"`
	Subject     string     `json:"subject"`
	Service     string     `json:"service"`
	Site        string     `json:"site"`
	Purpose     string     `json:"purpose,omitempty"`
	Policy      string     `json:"policy"`
	Device      string     `json:"device"`
	Grant       string     `json:"grant"` // grant id, never the grant itself
	Critical    bool       `json:"critical,omitempty"`
	BreakGlass  bool       `json:"breakGlass,omitempty"`
	StartedAt   time.Time  `json:"startedAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	RevokedBy   string     `json:"revokedBy,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Incident    string     `json:"incident,omitempty"`
}

// State is active, expired or revoked.
func (s *Session) State(now time.Time) string {
	switch {
	case s.RevokedAt != nil:
		return "revoked"
	case !now.Before(s.ExpiresAt):
		return "expired"
	}
	return "active"
}

// Delegation is a task an AI agent performs for a user.
type Delegation struct {
	ID          string     `json:"id"`
	Environment string     `json:"environment"`
	Owner       string     `json:"owner"`
	Agent       string     `json:"agent"`
	Task        string     `json:"task"`
	Parent      string     `json:"parent,omitempty"`
	Root        string     `json:"root"`
	Depth       int        `json:"depth"`
	Tools       []string   `json:"tools"`
	Budget      int64      `json:"budget"`
	Spent       int64      `json:"spent"`
	Key         string     `json:"key"` // thumbprint of the agent's key
	Groups      []string   `json:"groups,omitempty"`
	Roles       []string   `json:"roles,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
}

// Incident groups containment actions and their trail.
type Incident struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Service   string     `json:"service,omitempty"`
	Workload  string     `json:"workload,omitempty"`
	Severity  string     `json:"severity"`
	OpenedBy  string     `json:"openedBy"`
	OpenedAt  time.Time  `json:"openedAt"`
	ClosedAt  *time.Time `json:"closedAt,omitempty"`
	ClosedBy  string     `json:"closedBy,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	Recovered []string   `json:"recovered,omitempty"`
}

// Management lists access that every release must preserve and rights that
// none may go beyond.
type Management struct {
	Invariants []simulate.Invariant `json:"invariants"`
	Limits     []simulate.Limit     `json:"limits"`
}

type storedBundle struct {
	Issued   Issued          `json:"issued"`
	Envelope json.RawMessage `json:"envelope"`
}

type approvalSig struct {
	Approver  string `json:"approver"`
	Signature string `json:"signature"`
}

func envID(env, id string) string { return env + "/" + id }

// listEnv returns the documents of a kind that belong to an environment.
func listEnv[T any](tx store.Tx, kind, env string) ([]T, error) {
	var out []T
	after := ""
	prefix := env + "/"
	for {
		docs, err := tx.ListDocs(kind, after, 500)
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			if !strings.HasPrefix(d.ID, prefix) {
				continue
			}
			var v T
			if err := json.Unmarshal(d.Body, &v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if len(docs) < 500 {
			return out, nil
		}
		after = docs[len(docs)-1].ID
	}
}

// targeted returns the names of the instances a stage of pct percent covers:
// a stable prefix of the fleet ordered by a hash of the name, and never an
// empty set while there are instances.
func targeted(instances []Instance, pct int) map[string]bool {
	sorted := append([]Instance{}, instances...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Order != sorted[j].Order {
			return sorted[i].Order < sorted[j].Order
		}
		return sorted[i].Name < sorted[j].Name
	})
	n := (len(sorted)*pct + 99) / 100
	if n < 1 && len(sorted) > 0 && pct > 0 {
		n = 1
	}
	out := map[string]bool{}
	for _, i := range sorted[:n] {
		out[i.Name] = true
	}
	return out
}

// evidenceDoc is stored evidence with its exposure form.
type evidenceDoc struct {
	exposure.Evidence
	ID       string          `json:"id"`
	Instance string          `json:"instance,omitempty"`
	Results  json.RawMessage `json:"results,omitempty"`
	By       string          `json:"by,omitempty"`
}

func b64(b []byte) string            { return jose.B64(b) }
func unb64(s string) ([]byte, error) { return jose.UnB64(s) }
