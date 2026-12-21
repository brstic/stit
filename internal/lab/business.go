package lab

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/broker"
	"github.com/brstic/stit/internal/control"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/jose"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/store"
)

// Business is the part of the installation behind the applications: the
// orders broker and the licence broker (each in several replicas, as in
// several zones), the payment ledger and the isolated licence signer, with
// the Workshop's records in them.
type Business struct {
	H *control.Harness
	// Orders and Licenses are the replicas; all replicas of a broker share
	// one consistent store.
	Orders   []*broker.Broker
	Licenses []*broker.Broker
	Runners  []*enforce.Runner
	// OrdersData and LicenseData are the brokers' own databases.
	OrdersData  store.Store
	LicenseData store.Store
	Signer      *broker.Signer
	Ledger      *broker.Ledger
	// EntitleKeys verify licences.
	EntitleKeys    map[string]ed25519.PublicKey
	ProviderSecret []byte
	// Keys are the client keys of the applications.
	Keys map[string]ed25519.PrivateKey
	// Queues are the local audit queues of the replicas, by instance name.
	Queues map[string]*audit.Queue
}

// BusinessOptions adjust the rig.
type BusinessOptions struct {
	Replicas    int
	OrdersData  store.Store
	LicenseData store.Store
	Journal     store.Store
	// WrapSigner lets a test stand between the licence broker and its
	// signer.
	WrapSigner func(broker.LicenseSigner) broker.LicenseSigner
	// QueueCapacity bounds the local audit queue of every replica.
	QueueCapacity int
	CacheTTL      time.Duration
}

// MailTemplates are the lab's messages.
var MailTemplates = map[string]broker.Template{
	"order-confirmation": {Subject: "Order {{order_id}}", Text: "Thank you.\nYour order {{ order_id }} of {{total}} {{currency}} is {{status}}.\n"},
	"order-shipped":      {Subject: "Order {{order_id}} is on its way", Text: "Your order left on {{day}}.\n"},
}

// peerFromHeader identifies in-process callers; replicas reached over TLS
// replace it.
func peerFromHeader(r *http.Request) (identity.ID, error) {
	id, err := identity.Parse(r.Header.Get(control.PeerHeader))
	if err != nil || id.TrustDomain != TrustDomain {
		return identity.ID{}, fmt.Errorf("lab: no peer identity")
	}
	return id, nil
}

// NewBusiness builds the brokers against a harness whose policy has been
// released, and fills them with the Workshop's records.
func NewBusiness(h *control.Harness, o BusinessOptions) (*Business, error) {
	if o.Replicas < 1 {
		o.Replicas = 3
	}
	if o.QueueCapacity < 1 {
		o.QueueCapacity = 10000
	}
	for _, s := range []*store.Store{&o.OrdersData, &o.LicenseData, &o.Journal} {
		if *s == nil {
			*s = store.NewMemory()
		}
	}
	gk, err := h.Trust.GrantKeys()
	if err != nil {
		return nil, err
	}
	entitle, ledgerKey := keys.FromSeed(keys.Entitle, 41), keys.FromSeed("payment", 42)
	b := &Business{H: h, OrdersData: o.OrdersData, LicenseData: o.LicenseData, ProviderSecret: []byte("provider-secret-for-the-lab"),
		Keys: map[string]ed25519.PrivateKey{}, Queues: map[string]*audit.Queue{}, EntitleKeys: map[string]ed25519.PublicKey{entitle.ID: entitle.Public()}}
	for i, w := range []string{"shop-web", "orders-api", "backup-bot"} {
		b.Keys[w] = keys.FromSeed("workload", byte(60+i)).Private
	}
	b.Ledger = &broker.Ledger{Store: o.LicenseData, Key: ledgerKey.Private, Kid: ledgerKey.ID, ProviderSecret: b.ProviderSecret, Clock: h.Now}
	b.Signer = &broker.Signer{Key: &entitle.Private, Kid: entitle.ID, Ledger: map[string]ed25519.PublicKey{ledgerKey.ID: ledgerKey.Public()},
		Catalog: map[string][]string{"motoflasher-pro": {"use"}, "motoflasher-basic": {"use"}}, Journal: o.Journal, Clock: h.Now}

	replica := func(audience string, i int, data store.Store, critical bool) (*broker.Broker, error) {
		name := fmt.Sprintf("%s-%d", audience, i+1)
		id := identity.Broker(TrustDomain, Tenant, Environment, name)
		q, err := audit.NewQueue(o.QueueCapacity, "", nil)
		if err != nil {
			return nil, err
		}
		b.Queues[name] = q
		run := &enforce.Runner{ID: id, Version: "1.0.0", Trust: h.Trust, Ledger: data, Queue: q, Clock: h.Now,
			Transport: func(ctx context.Context, req enforce.SyncRequest) (*enforce.SyncResponse, error) {
				res := h.AsPeer(id, "POST", "/agent/v1/sync", req)
				if res.Status != http.StatusOK {
					return nil, fmt.Errorf("lab: sync answered %d %s", res.Status, res.Raw)
				}
				var out enforce.SyncResponse
				return &out, res.Into(&out)
			}}
		b.Runners = append(b.Runners, run)
		return &broker.Broker{Audience: audience, Critical: critical, Source: run, Store: data, Trusted: gk, Issuer: h.Trust.Issuer, Peer: peerFromHeader, Events: q, Clock: h.Now, CacheTTL: o.CacheTTL}, nil
	}
	for i := 0; i < o.Replicas; i++ {
		ob, err := replica("orders-broker", i, o.OrdersData, false)
		if err != nil {
			return nil, err
		}
		broker.RegisterOrders(ob)
		broker.RegisterExports(ob, 15*time.Minute)
		if err := broker.RegisterMail(ob, MailTemplates); err != nil {
			return nil, err
		}
		b.Orders = append(b.Orders, ob)
		lb, err := replica("license-broker", i, o.LicenseData, true)
		if err != nil {
			return nil, err
		}
		var ls broker.LicenseSigner = b.Signer
		if o.WrapSigner != nil {
			ls = o.WrapSigner(ls)
		}
		broker.RegisterLicensing(lb, ls)
		b.Licenses = append(b.Licenses, lb)
	}
	if err := b.Sync(); err != nil {
		return nil, err
	}
	return b, b.seed()
}

// Sync lets every replica talk to the control plane once (twice, so that
// acknowledgements are delivered).
func (b *Business) Sync() error {
	for round := 0; round < 2; round++ {
		for _, r := range b.Runners {
			if err := r.Once(context.Background()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *Business) seed() error {
	ctx := context.Background()
	err := b.OrdersData.Tx(ctx, Tenant, func(tx store.Tx) error {
		for _, o := range []broker.Order{
			{OrderID: "o-1001", Owner: "c-77", Status: "paid", Total: 1200000, Currency: "RSD", Day: "2026-12-15", Paid: true, RecipientConfirmed: true, Email: "c77@example.test", Address: "Bulevar 1, Beograd", CardLast4: "4242", InternalNote: "VIP, do not upsell", Margin: 310000},
			{OrderID: "o-1002", Owner: "c-77", Status: "shipped", Total: 450000, Currency: "RSD", Day: "2026-12-16", Paid: true, RecipientConfirmed: true, Email: "c77@example.test", Address: "Bulevar 1, Beograd", CardLast4: "4242", InternalNote: "", Margin: 90000},
			{OrderID: "o-1003", Owner: "c-77", Status: "paid", Total: 90000, Currency: "RSD", Day: "2026-12-16", Paid: true, RecipientConfirmed: false, Email: "c77@example.test", Address: "unconfirmed", CardLast4: "4242", Margin: 20000},
			{OrderID: "o-2001", Owner: "c-88", Status: "paid", Total: 990000, Currency: "RSD", Day: "2026-12-16", Paid: true, RecipientConfirmed: true, Email: "c88@example.test", Address: "Kej 8, Novi Sad", CardLast4: "1881", InternalNote: "chargeback history", Margin: 250000},
			{OrderID: "o-2002", Owner: "c-88", Status: "new", Total: 150000, Currency: "RSD", Day: "2026-12-17", Paid: false, Email: "c88@example.test", Address: "Kej 8, Novi Sad", CardLast4: "1881", Margin: 30000},
		} {
			if err := broker.SeedOrder(tx, o); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Another organisation in the same database, with ids that collide on
	// purpose.
	err = b.OrdersData.Tx(ctx, "rival", func(tx store.Tx) error {
		for _, o := range []broker.Order{
			{OrderID: "o-1001", Owner: "c-77", Status: "paid", Total: 77700, Currency: "EUR", Day: "2026-12-15", Paid: true, RecipientConfirmed: true, Email: "rival-customer@example.test", Address: "Rival Street 1", CardLast4: "9999", InternalNote: "rival secret", Margin: 1},
			{OrderID: "o-9001", Owner: "rita", Status: "paid", Total: 5000, Currency: "EUR", Day: "2026-12-15", Paid: true, RecipientConfirmed: true, Email: "rita@example.test", Address: "Rival Street 2", CardLast4: "0000", InternalNote: "rival secret"},
		} {
			if err := broker.SeedOrder(tx, o); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return b.LicenseData.Tx(ctx, Tenant, func(tx store.Tx) error {
		for _, p := range []broker.Purchase{
			{PurchaseID: "p-501", Owner: "c-77", Product: "motoflasher-pro", Amount: 2400000, Currency: "RSD"},
			{PurchaseID: "p-502", Owner: "c-77", Product: "motoflasher-basic", Amount: 900000, Currency: "RSD"},
			{PurchaseID: "p-601", Owner: "c-88", Product: "motoflasher-pro", Amount: 2400000, Currency: "RSD"},
		} {
			if err := broker.SeedPurchase(tx, p); err != nil {
				return err
			}
		}
		return nil
	})
}

// Pay delivers a payment provider notification to the ledger.
func (b *Business) Pay(kind, purchase string, amount int64) error {
	body, _ := json.Marshal(broker.Notification{Type: kind, Tenant: Tenant, Purchase: purchase, Amount: amount, Currency: "RSD", Reference: "prov-" + purchase})
	return b.Ledger.Notify(context.Background(), broker.ProviderSignature(b.ProviderSecret, body, b.H.Now()), body)
}

// Op describes one operation an application asks for.
type Op struct {
	// Workload is the application; User the signed-in person it serves.
	Workload, User string
	Operation      string
	ResourceType   string
	ResourceID     string
	Params         map[string]any
	Amount         int64
	Intent         string
	Approval       string
	// Delegation, when set, replaces the user: the task's id and key.
	Delegation    string
	DelegationKey ed25519.PrivateKey
}

// Authorized is a grant with what is needed to use it.
type Authorized struct {
	Result   control.Result
	Grant    string
	Audience string
	Key      ed25519.PrivateKey
}

// Authorize asks the control plane for an operation grant, as the workload.
func (b *Business) Authorize(o Op) *Authorized {
	key := b.Keys[o.Workload]
	body := map[string]any{"resource": map[string]string{"type": o.ResourceType, "id": o.ResourceID}, "intent": o.Intent, "amount": o.Amount}
	var opts []control.Opt
	if o.Delegation != "" {
		key = o.DelegationKey
		body["delegation"] = o.Delegation
		proof, _ := grant.Prove(o.Delegation, control.ProofAudience, key, b.H.Now())
		opts = append(opts, control.Header(control.ProofHeader, proof))
	} else {
		body["subjectToken"] = "token-" + o.User
	}
	body["jwk"] = jose.NewJWK(key.Public().(ed25519.PublicKey))
	if o.Params != nil {
		body["params"] = o.Params
	}
	res := b.H.AsPeer(identity.Workload(TrustDomain, Tenant, Environment, o.Workload), "POST", "/v1/operations/"+o.Operation+"/authorize", body, opts...)
	a := &Authorized{Result: res, Key: key}
	a.Grant, _ = res.Body["grant"].(string)
	a.Audience, _ = res.Body["audience"].(string)
	return a
}

// Reply is a broker's answer.
type Reply struct {
	Status int
	Code   string
	Raw    []byte
	Result any
}

// Row returns the result as one object.
func (r Reply) Row() map[string]any {
	m, _ := r.Result.(map[string]any)
	return m
}

// Rows returns the result as a list of objects.
func (r Reply) Rows() []map[string]any {
	list, _ := r.Result.([]any)
	var out []map[string]any
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// Execute presents a grant to one broker replica.
func (b *Business) Execute(target *broker.Broker, o Op, a *Authorized) Reply {
	proof, _ := grant.Prove(a.Grant, target.Audience, a.Key, b.H.Now())
	return b.Send(target, o, a.Grant, proof)
}

// Send presents an arbitrary grant and proof (for abuse cases).
func (b *Business) Send(target *broker.Broker, o Op, grantCompact, proof string) Reply {
	body := map[string]any{"resource": map[string]string{"type": o.ResourceType, "id": o.ResourceID}}
	if o.Params != nil {
		body["params"] = o.Params
	}
	if o.Amount != 0 {
		body["amount"] = o.Amount
	}
	if o.Approval != "" {
		body["approval"] = o.Approval
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/v1/operations/"+o.Operation, bytes.NewReader(raw))
	req.Header.Set(control.PeerHeader, identity.Workload(TrustDomain, Tenant, Environment, o.Workload).String())
	req.Header.Set("Stit-Grant", grantCompact)
	req.Header.Set("Stit-Proof", proof)
	rec := httptest.NewRecorder()
	target.Handler().ServeHTTP(rec, req)
	out := Reply{Status: rec.Code, Raw: rec.Body.Bytes()}
	var parsed struct {
		Result any `json:"result"`
		Error  struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	json.Unmarshal(out.Raw, &parsed)
	out.Result, out.Code = parsed.Result, parsed.Error.Code
	return out
}

// Do authorizes and executes in one step on the first replica of the
// broker the grant names.
func (b *Business) Do(o Op) Reply {
	a := b.Authorize(o)
	if a.Grant == "" {
		return Reply{Status: a.Result.Status, Code: a.Result.Code(), Raw: a.Result.Raw}
	}
	return b.Execute(b.Replica(a.Audience, 0), o, a)
}

// Replica returns replica i of the broker with the given audience.
func (b *Business) Replica(audience string, i int) *broker.Broker {
	if audience == "license-broker" {
		return b.Licenses[i%len(b.Licenses)]
	}
	return b.Orders[i%len(b.Orders)]
}
