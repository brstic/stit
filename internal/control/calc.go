package control

import (
	"net/http"
	"time"
)

// calculations are the requests that keep a processor busy: compiling a
// policy, replaying traffic against it, computing exposure, checking the
// chain of the trail. A revocation changes hands several times on its way
// (network, database, signature) and would wait behind all of them each
// time; so only some run at once and a part of the machine stays free.
var calculations = map[string]bool{
	"POST /v1/policies/validate":           true,
	"POST /v1/policies":                    true,
	"POST /v1/policies/{number}/approvals": true,
	"POST /v1/simulations":                 true,
	"POST /v1/releases":                    true,
	"PUT /v1/management":                   true,
	"GET /v1/overview":                     true,
	"GET /v1/services":                     true,
	"GET /v1/exposure/{service}":           true,
	"GET /v1/audit/verify":                 true,
}

// calcWait is how long a calculation waits for its turn before it is
// refused with 503 busy.
const calcWait = 20 * time.Second

// calcPlaces leaves a quarter of the processors, one at least, to the rest.
func calcPlaces(processors int) int { return max(1, processors-max(1, processors/4)) }

// inTurn runs a calculation when its turn comes.
func (s *Server) inTurn(h handler) handler {
	return func(c *reqCtx) (*response, error) {
		done := s.calc.Take(c.r.Context(), c.p.Tenant, calcWait)
		if done == nil {
			e := fail(http.StatusServiceUnavailable, "busy", "the control plane is busy with other calculations; try again")
			e.Retry = 5 * time.Second
			return nil, e
		}
		defer done()
		return h(c)
	}
}
