package broker

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/brstic/stit/internal/store"
)

// Document kinds of the orders broker.
const (
	KindOrder  = "order"
	KindRefund = "refund"
	KindLedger = "ledger-entry"
)

// Order is the authoritative record of an order. Only the fields a rule
// names ever leave the broker.
type Order struct {
	OrderID            string `json:"order_id"`
	Tenant             string `json:"tenant"`
	Owner              string `json:"owner"`
	Status             string `json:"status"`
	Total              int64  `json:"total"`
	Currency           string `json:"currency"`
	Day                string `json:"day"`
	Paid               bool   `json:"paid"`
	Refunded           bool   `json:"refunded"`
	RecipientConfirmed bool   `json:"recipient_confirmed"`
	// Internal fields: present in the record, never in a rule's field list.
	Email        string `json:"email"`
	Address      string `json:"address"`
	CardLast4    string `json:"card_last4"`
	InternalNote string `json:"internal_note"`
	Margin       int64  `json:"margin"`
}

// SeedOrder stores an order (setup and tests).
func SeedOrder(tx store.Tx, o Order) error {
	o.Tenant = tx.Tenant()
	_, err := tx.PutDoc(KindOrder, o.OrderID, o, store.AnyVersion)
	return err
}

func loadDoc(kind string) func(tx store.Tx, id string) (map[string]any, error) {
	return func(tx store.Tx, id string) (map[string]any, error) {
		var rec map[string]any
		if _, err := tx.GetDoc(kind, id, &rec); err != nil {
			return nil, err
		}
		return rec, nil
	}
}

// RegisterOrders adds the operations of the orders broker.
func RegisterOrders(b *Broker) {
	// One order of the signed-in customer. The decision already established
	// tenant and ownership on the authoritative record.
	b.Register("order.read", Operation{ResourceType: "order", Load: loadDoc(KindOrder), Run: func(c *Call) (any, *Failure) {
		return c.Record, nil
	}})

	// Search is the same rule applied to many rows: every candidate is
	// filtered by owner inside the broker, whatever the query says. The
	// resource names the owner whose orders are searched, so the ownership
	// check of the decision applies to the search itself.
	b.Register("order.search", Operation{ResourceType: "order",
		Load: func(tx store.Tx, id string) (map[string]any, error) {
			return map[string]any{"tenant": tx.Tenant(), "owner": id}, nil
		},
		Run: func(c *Call) (any, *Failure) {
			status, _ := c.Params["status"].(string)
			var rows []map[string]any
			err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
				rows = nil
				after := ""
				for {
					docs, err := tx.ListDocs(KindOrder, after, 200)
					if err != nil {
						return err
					}
					for _, d := range docs {
						var o map[string]any
						if jsonUnmarshal(d.Body, &o) != nil {
							continue
						}
						if o["owner"] != c.Claims.Subject || o["tenant"] != c.Claims.Tenant {
							continue
						}
						if status != "" && o["status"] != status {
							continue
						}
						rows = append(rows, o)
					}
					if len(docs) < 200 {
						return nil
					}
					after = docs[len(docs)-1].ID
				}
			})
			if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i]["order_id"].(string) < rows[j]["order_id"].(string) })
			return rows, nil
		}})

	// An aggregate over the organisation's own orders: totals per day, no
	// row of any customer.
	b.Register("report.generate", Operation{ResourceType: "report",
		Load: func(tx store.Tx, id string) (map[string]any, error) {
			return map[string]any{"tenant": tx.Tenant()}, nil
		},
		Run: func(c *Call) (any, *Failure) {
			type agg struct {
				orders, revenue int64
				currency        string
			}
			days := map[string]*agg{}
			err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
				after := ""
				for {
					docs, err := tx.ListDocs(KindOrder, after, 500)
					if err != nil {
						return err
					}
					for _, d := range docs {
						var o Order
						if jsonUnmarshal(d.Body, &o) != nil || !o.Paid || o.Refunded {
							continue
						}
						a := days[o.Day]
						if a == nil {
							a = &agg{currency: o.Currency}
							days[o.Day] = a
						}
						a.orders++
						a.revenue += o.Total
					}
					if len(docs) < 500 {
						return nil
					}
					after = docs[len(docs)-1].ID
				}
			})
			if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
			}
			var rows []map[string]any
			for day, a := range days {
				rows = append(rows, map[string]any{"day": day, "orders": a.orders, "revenue": a.revenue, "currency": a.currency})
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i]["day"].(string) < rows[j]["day"].(string) })
			return rows, nil
		}})

	// A refund moves money once. The refund record, the order's state and
	// the ledger entry change in one transaction, and the refund record is
	// keyed by the order: a second refund of the same order cannot exist.
	b.Register("order.refund", Operation{ResourceType: "order", Load: loadDoc(KindOrder), Completed: func(tx store.Tx, c *Call) (any, bool, error) {
		var prior map[string]any
		if _, err := tx.GetDoc(KindRefund, c.Claims.Resource, &prior); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			return nil, false, err
		}
		// The same refund: same intent, same amount, asked for by the same
		// person. Anything else is somebody else's question about an order
		// that already has a refund, and goes through the checks.
		if prior["intent"] != c.Claims.Intent || prior["amount"] != float64(c.Amount) || prior["by"] != c.Claims.Subject {
			return nil, false, nil
		}
		return prior, true, nil
	}, Run: func(c *Call) (any, *Failure) {
		id := c.Claims.Resource
		var out map[string]any
		var fail *Failure
		err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
			out, fail = nil, nil
			var prior map[string]any
			if _, err := tx.GetDoc(KindRefund, id, &prior); err == nil {
				// The same intent gets the same outcome back; anything else
				// is a different refund of an order that has one.
				if prior["intent"] == c.Claims.Intent && prior["amount"] == float64(c.Amount) {
					out = prior
					return nil
				}
				fail = refuse(http.StatusConflict, CodeConflict, "the order already has a refund")
				return nil
			}
			var o Order
			ver, err := tx.GetDoc(KindOrder, id, &o)
			if err != nil {
				return err
			}
			// Re-checked inside the transaction that changes it.
			if !o.Paid || o.Refunded || c.Amount > o.Total {
				fail = refuse(http.StatusConflict, CodeConflict, "the order cannot be refunded for this amount")
				return nil
			}
			o.Refunded, o.Status = true, "refunded"
			if _, err := tx.PutDoc(KindOrder, id, o, ver); err != nil {
				return err
			}
			out = map[string]any{"refund_id": "rf-" + id, "order_id": id, "amount": c.Amount, "currency": o.Currency, "intent": c.Claims.Intent, "status": "refunded", "by": c.Claims.Subject}
			if _, err := tx.PutDoc(KindRefund, id, out, store.MustCreate); err != nil {
				return err
			}
			if _, err := tx.PutDoc(KindLedger, "refund:"+id, map[string]any{"type": "refund", "order_id": id, "amount": -c.Amount, "currency": o.Currency, "grant": c.Claims.ID}, store.MustCreate); err != nil {
				return err
			}
			// The trail and the message to the payment provider are part
			// of the same transaction as the effect.
			if err := tx.AppendAudit(&store.AuditEvent{Source: c.Broker.Audience, Actor: c.Claims.Subject, Action: "order.refund", Resource: "order/" + id, Outcome: "ok",
				Detail: mustJSON(map[string]any{"amount": c.Amount, "intent": c.Claims.Intent, "grant": c.Claims.ID})}); err != nil {
				return err
			}
			return tx.Enqueue("order.refunded", map[string]any{"order_id": id, "amount": c.Amount, "currency": o.Currency})
		})
		if err != nil {
			code := CodeStore
			if strings.Contains(err.Error(), "conflict") {
				// Lost a race with the same refund on another replica.
				return nil, refuse(http.StatusConflict, CodeConflict, err.Error())
			}
			return nil, refuse(http.StatusServiceUnavailable, code, err.Error())
		}
		if fail != nil {
			return nil, fail
		}
		c.Broker.Invalidate(c.Claims.Tenant, "order", id)
		return out, nil
	}})
}
