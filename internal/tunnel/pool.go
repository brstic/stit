package tunnel

import (
	"context"
	"crypto/ed25519"
	"errors"
	"math/rand/v2"
	"net/http"
	"time"
)

// Pool opens flows through several relays - one per zone. A relay that
// cannot be reached, or that has no connector for the service right now, is
// skipped and the next zone is tried: losing a zone costs the flows that ran
// through it and nothing else. A refusal that is a decision (the grant is
// not valid, the policy says no) is returned as it is; asking another zone
// would only ask the same question again.
type Pool struct {
	Dialers []*Dialer
	// Attempt bounds one relay's try. Default 3 s.
	Attempt time.Duration
}

// retryable reports whether another zone might answer differently.
func retryable(err error) bool {
	var r *Refused
	if !errors.As(err, &r) {
		return true // transport: connect, TLS, reset
	}
	switch r.Status {
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusTooManyRequests:
		// No connector here, overloaded, shutting down, not yet confirmed
		// after a restart - all states of one relay or one connector.
		return r.Reason != "lease_expired" && r.Reason != "bundle_expired"
	}
	return false
}

// Dial tries the relays in random order and returns the first flow, with the
// index of the relay that carried it.
func (p *Pool) Dial(ctx context.Context, service, grantCompact, audience string, key ed25519.PrivateKey) (*Conn, int, error) {
	if len(p.Dialers) == 0 {
		return nil, -1, errors.New("tunnel: no relays configured")
	}
	attempt := p.Attempt
	if attempt <= 0 {
		attempt = 3 * time.Second
	}
	var last error
	for _, i := range rand.Perm(len(p.Dialers)) {
		actx, cancel := context.WithTimeout(ctx, attempt)
		c, err := p.Dialers[i].Dial(actx, service, grantCompact, audience, key)
		cancel()
		if err == nil {
			return c, i, nil
		}
		last = err
		if !retryable(err) || ctx.Err() != nil {
			return nil, i, err
		}
	}
	return nil, -1, last
}
