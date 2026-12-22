package control

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/netinv"
	"github.com/brstic/stit/internal/store"
)

const kindNetwork = "network-inventory"

// networkDoc is the last report of a site and source. It does not expire:
// a path that was open stays a finding until somebody looks again.
type networkDoc struct {
	Report netinv.Report `json:"report"`
	By     string        `json:"by"`
	At     time.Time     `json:"at"`
}

type networkView struct {
	networkDoc
	Concerns []netinv.Concern `json:"concerns"`
}

func (s *Server) putNetworkInventory(c *reqCtx) (*response, error) {
	if err := c.need(authn.RoleOperator); err != nil {
		return nil, err
	}
	var r netinv.Report
	if err := c.decode(&r); err != nil {
		return nil, err
	}
	if err := r.Check(); err != nil {
		return nil, fail(http.StatusBadRequest, "report_invalid", "%v", err)
	}
	out := networkView{networkDoc: networkDoc{Report: r, By: c.p.Subject, At: s.now()}}
	err := s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil {
			return err
		}
		if res == nil {
			return errNotFound
		}
		known := false
		for _, svc := range res.Set.Services {
			known = known || svc.Spec.Site == r.Site
		}
		if !known {
			return fail(http.StatusBadRequest, "unknown_site", "no service of the released policy is at site %q", r.Site)
		}
		out.Concerns = netinv.Judge(res.Set, &r)
		if _, err := tx.PutDoc(kindNetwork, envID(c.env, r.Site+"/"+r.Source), out.networkDoc, store.AnyVersion); err != nil {
			return err
		}
		return tx.AppendAudit(c.audit("inventory.network", "site/"+r.Site, "ok", "", map[string]any{"source": r.Source, "openings": len(r.Openings), "concerns": len(out.Concerns)}))
	})
	if err != nil {
		return nil, err
	}
	return ok(out)
}

func (s *Server) listNetworkInventory(c *reqCtx) (*response, error) {
	if err := c.need(adminRoles...); err != nil {
		return nil, err
	}
	out := []networkView{}
	err := s.tx(c, func(tx store.Tx) error {
		_, res, _, err := s.stable(tx, c.p.Tenant, c.env)
		if err != nil || res == nil {
			return err
		}
		docs, err := listEnv[networkDoc](tx, kindNetwork, c.env)
		for _, d := range docs {
			out = append(out, networkView{networkDoc: d, Concerns: netinv.Judge(res.Set, &d.Report)})
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return ok(map[string]any{"environment": c.env, "reports": out})
}

// networkFindings compares the reports with the policy now in force: one
// finding per source and service.
func (s *Server) networkFindings(tx store.Tx, env string, res *compile.Result) ([]exposure.Finding, error) {
	docs, err := listEnv[networkDoc](tx, kindNetwork, env)
	if err != nil {
		return nil, err
	}
	var out []exposure.Finding
	for _, d := range docs {
		at := map[string]int{}
		details := map[string][]string{}
		for _, c := range netinv.Judge(res.Set, &d.Report) {
			i, there := at[c.Service]
			if !there {
				i = len(out)
				at[c.Service] = i
				out = append(out, exposure.Finding{ID: "network-" + d.Report.Site + "-" + d.Report.Source + "-" + c.Service, Kind: "network-opening", Subject: c.Service, Severity: c.Severity, SeenAt: d.At})
			}
			if c.Severity == "high" {
				out[i].Severity = "high"
			}
			details[c.Service] = append(details[c.Service], c.Detail)
		}
		for name, i := range at {
			all := details[name]
			more := ""
			if len(all) > 5 {
				more = "; and " + strconv.Itoa(len(all)-5) + " more"
				all = all[:5]
			}
			out[i].Detail = strings.Join(all, "; ") + more + " (" + d.Report.Source + ", " + d.At.UTC().Format("2006-01-02") + ")"
		}
	}
	return out, nil
}
