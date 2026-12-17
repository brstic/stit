package tunnel

import (
	"context"
	"errors"
	"testing"
)

func TestOnlyStatesOfAZoneAreRetried(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{errors.New("connection refused"), true},
		{context.DeadlineExceeded, true},
		{&Refused{Status: 503, Reason: "relay_no_connector"}, true},
		{&Refused{Status: 503, Reason: "state_unconfirmed"}, true},
		{&Refused{Status: 429, Reason: "relay_overloaded"}, true},
		{&Refused{Status: 503, Reason: "lease_expired"}, false},
		{&Refused{Status: 403, Reason: "grant_revoked"}, false},
		{&Refused{Status: 403, Reason: "policy_withdrawn"}, false},
		{&Refused{Status: 403, Reason: "proof_key_mismatch"}, false},
	} {
		if got := retryable(c.err); got != c.want {
			t.Errorf("%v: retry %v, want %v", c.err, got, c.want)
		}
	}
	if _, _, err := (&Pool{}).Dial(context.Background(), "s", "g", "a", nil); err == nil {
		t.Error("an empty pool dialled")
	}
}
