package enforce

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/keys"
)

// A gateway that cannot reach the control plane has to say so, once per
// cause, and not with every attempt.
func TestLostContactIsReportedOncePerCause(t *testing.T) {
	k := func(purpose string, n byte) *keys.Key { return keys.FromSeed(purpose, n) }
	answers := []error{errors.New("refused"), errors.New("refused"), errors.New("timeout"), nil, nil}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var said []string
	r := &Runner{
		ID: identity.Gateway("stit.test", "t", "e", "g"), Wait: 1,
		Trust: keys.NewTrust("stit.test", "stit-control", k(keys.Grant, 1), k(keys.Lease, 2), k(keys.Revocation, 3), k(keys.Bundle, 4), k(keys.Cosign, 5)),
		Transport: func(context.Context, SyncRequest) (*SyncResponse, error) {
			if len(answers) == 0 {
				cancel()
				return nil, context.Canceled
			}
			err := answers[0]
			answers = answers[1:]
			return &SyncResponse{}, err
		},
		OnContact: func(err error) {
			if err == nil {
				said = append(said, "back")
			} else {
				said = append(said, err.Error())
			}
		},
	}
	r.Run(ctx)
	if got := strings.Join(said, ","); got != "refused,timeout,back" {
		t.Errorf("reported %q", got)
	}
}
