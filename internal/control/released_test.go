package control

import (
	"context"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/store"
)

// counting counts how often the source of a revision is read.
type counting struct {
	store.Store
	reads int
}

type countingTx struct {
	store.Tx
	c *counting
}

func (c *counting) Tx(ctx context.Context, tenant string, fn func(store.Tx) error) error {
	return c.Store.Tx(ctx, tenant, func(tx store.Tx) error { return fn(countingTx{tx, c}) })
}

func (t countingTx) GetRevisionNumber(env string, n int64) (*store.Revision, error) {
	t.c.reads++
	return t.Tx.GetRevisionNumber(env, n)
}

// A decision does not read the policy's source again, and a new release is
// in force with the next one.
func TestDecisionsDoNotReadThePolicyAgain(t *testing.T) {
	h, c := released(t)
	st := &counting{Store: h.Server.Store}
	h.Server.Store = st
	open := func() Result {
		return h.Do("mila", "POST", "/v1/sessions", map[string]string{"service": "orders-db", "purpose": "maintenance"}, h.WithProof("mila"))
	}
	want(t, h.RegisterDevice("mila"), 201, "")
	want(t, open(), 201, "")
	st.reads = 0
	for range 5 {
		want(t, open(), 201, "")
	}
	if st.reads != 0 {
		t.Errorf("five sessions read the policy %d times", st.reads)
	}
	next := strings.NewReplacer("purposes: [maintenance, incident]", "purposes: [incident]", "purpose: maintenance", "purpose: incident").Replace(string(examples.Workshop("target")))
	if n, r := h.Release([]byte(next), c); n == 0 {
		t.Fatalf("release: %s", r.Raw)
	}
	if r := open(); r.Status != 403 {
		t.Errorf("the purpose the new release took away: %d %s", r.Status, r.Raw)
	}
}
