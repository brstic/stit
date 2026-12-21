package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/brstic/stit/internal/store"
)

// KindExport is a prepared export: rows with the columns the rule allowed,
// for one person, until a moment.
const KindExport = "export"

const (
	// CodeExportTooLarge refuses instead of cutting off: half an export
	// that looks whole is worse than none.
	CodeExportTooLarge = "export_too_large"
	// ExportReads is how often one export can be fetched: once, and again
	// when the answer was lost.
	ExportReads = 3
	exportRows  = 50000
)

// Export is the stored document.
type Export struct {
	ID      string           `json:"export_id"`
	Tenant  string           `json:"tenant"`
	Owner   string           `json:"owner"`
	Intent  string           `json:"intent"`
	Amount  int64            `json:"amount"`
	Params  map[string]any   `json:"params"`
	Created time.Time        `json:"created"`
	Expires time.Time        `json:"expires"`
	Rows    []map[string]any `json:"rows"`
}

func (e *Export) receipt() map[string]any {
	return map[string]any{"export_id": e.ID, "rows": len(e.Rows), "expires_at": e.Expires.Unix()}
}

// RegisterExports adds exports of orders as an operation of its own, in two
// steps. "export.create" copies at most the number of rows the grant names
// (its amount, so the rule's amount limits, daily total and approval apply to
// rows) with the columns the rule lists. "export.read" hands the copy to the
// person it was made for, until it expires.
func RegisterExports(b *Broker, ttl time.Duration) {
	id := func(c *Call) string {
		sum := sha256.Sum256([]byte(c.Claims.Tenant + "\x00" + c.Claims.Subject + "\x00" + c.Claims.Intent))
		return "x-" + hex.EncodeToString(sum[:16])
	}
	b.Register("export.create", Operation{ResourceType: "export-source",
		Load: func(tx store.Tx, id string) (map[string]any, error) {
			if id != "orders" {
				return nil, store.ErrNotFound
			}
			return map[string]any{"tenant": tx.Tenant()}, nil
		},
		Completed: func(tx store.Tx, c *Call) (any, bool, error) {
			var e Export
			if _, err := tx.GetDoc(KindExport, id(c), &e); errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			} else if err != nil {
				return nil, false, err
			}
			same := e.Amount == c.Amount && string(mustJSON(e.Params)) == string(mustJSON(c.Params)) && c.Broker.now().Before(e.Expires)
			return e.receipt(), same, nil
		},
		Run: func(c *Call) (any, *Failure) {
			from, to, status, ok := exportFilter(c.Params)
			fields := c.Policy.Spec.Result.Fields
			if !ok || len(fields) == 0 || c.Amount < 1 || c.Amount > exportRows {
				return nil, refuse(http.StatusBadRequest, CodeMalformed, "export")
			}
			now := c.Broker.now()
			e := Export{ID: id(c), Tenant: c.Claims.Tenant, Owner: c.Claims.Subject, Intent: c.Claims.Intent, Amount: c.Amount, Params: c.Params, Created: now, Expires: now.Add(ttl)}
			var fail *Failure
			err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
				e.Rows, fail = []map[string]any{}, nil
				after := ""
				for {
					docs, err := tx.ListDocs(KindOrder, after, 500)
					if err != nil {
						return err
					}
					for _, d := range docs {
						after = d.ID
						var o map[string]any
						if jsonUnmarshal(d.Body, &o) != nil || o["tenant"] != c.Claims.Tenant {
							continue
						}
						day, _ := o["day"].(string)
						if day < from || day > to || status != "" && o["status"] != status {
							continue
						}
						if int64(len(e.Rows)) == c.Amount {
							fail = refuse(http.StatusUnprocessableEntity, CodeExportTooLarge, "")
							return nil
						}
						row := map[string]any{}
						for _, f := range fields {
							if v, ok := o[f]; ok {
								row[f] = v
							}
						}
						e.Rows = append(e.Rows, row)
					}
					if len(docs) < 500 {
						break
					}
				}
				sort.SliceStable(e.Rows, func(i, j int) bool {
					a, _ := e.Rows[i]["order_id"].(string)
					b, _ := e.Rows[j]["order_id"].(string)
					return a < b
				})
				if _, err := tx.PutDoc(KindExport, e.ID, e, store.MustCreate); err != nil {
					return err
				}
				return tx.AppendAudit(&store.AuditEvent{Source: c.Broker.Audience, Actor: c.Claims.Subject, Action: "export.create", Resource: "export/" + e.ID, Outcome: "ok",
					Detail: mustJSON(map[string]any{"rows": len(e.Rows), "asked": c.Amount, "params": c.Params, "fields": fields, "expires": e.Expires.Unix(), "grant": c.Claims.ID})})
			})
			switch {
			case errors.Is(err, store.ErrConflict):
				return nil, refuse(http.StatusConflict, CodeConflict, "this intent already has another export")
			case err != nil:
				return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
			case fail != nil:
				return nil, fail
			}
			return e.receipt(), nil
		}})

	b.Register("export.read", Operation{ResourceType: "export",
		Load: func(tx store.Tx, id string) (map[string]any, error) {
			var e Export
			if _, err := tx.GetDoc(KindExport, id, &e); err != nil {
				return nil, err
			}
			if !b.now().Before(e.Expires) {
				return nil, store.ErrNotFound // whether or not it was purged yet
			}
			return map[string]any{"tenant": e.Tenant, "owner": e.Owner}, nil
		},
		Run: func(c *Call) (any, *Failure) {
			var e Export
			err := c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
				e = Export{}
				if _, err := tx.GetDoc(KindExport, c.Claims.Resource, &e); err != nil {
					return err
				}
				return nil
			})
			if errors.Is(err, store.ErrNotFound) || err == nil && (!c.Broker.now().Before(e.Expires) || e.Owner != c.Claims.Subject) {
				return nil, refuse(http.StatusForbidden, "object_not_accessible", "")
			}
			if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
			}
			if len(e.Rows) > c.Policy.Spec.Result.MaxRows {
				return nil, refuse(http.StatusUnprocessableEntity, CodeResult, "")
			}
			n, ok, err := c.Broker.Store.Consume(c.Context, "export/"+c.Claims.Tenant+"/"+e.ID, ExportReads, e.Expires)
			if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeStore, err.Error())
			}
			if !ok {
				return nil, refuse(http.StatusForbidden, "export_already_read", "")
			}
			// Recorded before it leaves.
			err = c.Broker.Store.Tx(c.Context, c.Claims.Tenant, func(tx store.Tx) error {
				return tx.AppendAudit(&store.AuditEvent{Source: c.Broker.Audience, Actor: c.Claims.Subject, Action: "export.read", Resource: "export/" + e.ID, Outcome: "ok",
					Detail: mustJSON(map[string]any{"rows": len(e.Rows), "time": n, "grant": c.Claims.ID})})
			})
			if err != nil {
				return nil, refuse(http.StatusServiceUnavailable, CodeAudit, err.Error())
			}
			return e.Rows, nil
		}})
}

// exportFilter reads the parameters: two days, both included, and an
// optional status. Anything else is refused.
func exportFilter(p map[string]any) (from, to, status string, ok bool) {
	for k, v := range p {
		s, isText := v.(string)
		if !isText {
			return "", "", "", false
		}
		switch k {
		case "from":
			from = s
		case "to":
			to = s
		case "status":
			status = s
		default:
			return "", "", "", false
		}
	}
	for _, d := range []string{from, to} {
		if _, err := time.Parse(time.DateOnly, d); err != nil {
			return "", "", "", false
		}
	}
	return from, to, status, from <= to
}

// PurgeExports deletes the exports that have expired.
func PurgeExports(ctx context.Context, b *Broker, tenant string) (int, error) {
	n := 0
	err := b.Store.Tx(ctx, tenant, func(tx store.Tx) error {
		n = 0
		after := ""
		for {
			docs, err := tx.ListDocs(KindExport, after, 20)
			if err != nil {
				return err
			}
			for _, d := range docs {
				after = d.ID
				var e Export
				if jsonUnmarshal(d.Body, &e) != nil || b.now().Before(e.Expires) {
					continue
				}
				if err := tx.DeleteDoc(KindExport, d.ID); err != nil {
					return err
				}
				n++
			}
			if len(docs) < 20 {
				return nil
			}
		}
	})
	return n, err
}
