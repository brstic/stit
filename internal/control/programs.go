package control

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/exposure"
	"github.com/brstic/stit/internal/store"
)

const (
	kindStarted = "started-program"
	// maxStarted bounds the programs kept per workload and host.
	maxStarted = 50
	// commLen is how much of a program's name the kernel keeps.
	commLen = 15
)

// Started is a program a host agent saw a workload start although it is not
// in the workload's sandbox.execute. The host compares, for it knows which
// names the listed files have there.
type Started struct {
	Instance  string    `json:"instance"`
	Host      string    `json:"host,omitempty"`
	Workload  string    `json:"workload"`
	Name      string    `json:"name"`
	Count     int       `json:"count"` // in the last report that had any
	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (s *Server) absorbPrograms(tx store.Tx, env string, inst *Instance, owner map[int]string, inv *Inventory) error {
	now := s.now()
	old, err := listEnv[Started](tx, kindStarted, env)
	if err != nil {
		return err
	}
	id := func(p *Started) string { return envID(env, p.Instance+"/"+p.Workload+"/"+p.Name) }
	known, kept := map[string]Started{}, map[string]int{}
	for _, p := range old {
		if !now.Before(p.ExpiresAt) {
			if err := tx.DeleteDoc(kindStarted, id(&p)); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			continue
		}
		if p.Instance == inst.Name {
			known[id(&p)] = p
			kept[p.Workload]++
		}
	}
	for i, r := range inv.Programs {
		if i == maxConnections {
			break
		}
		name := owner[r.UID]
		if name == "" || r.Count < 1 || r.Name == "" || len(r.Name) > 4*commLen || strings.ContainsFunc(r.Name, unicode.IsControl) {
			continue
		}
		p := &Started{Instance: inst.Name, Host: inv.Host.Hostname, Workload: name, Name: r.Name, Count: r.Count, FirstSeen: now, LastSeen: now, ExpiresAt: now.Add(dependencyTTL)}
		if was, ok := known[id(p)]; ok {
			p.FirstSeen = was.FirstSeen
		} else if kept[name] >= maxStarted {
			continue // fifty findings about one workload say enough
		} else {
			kept[name]++
			known[id(p)] = *p
		}
		if _, err := tx.PutDoc(kindStarted, id(p), p, store.AnyVersion); err != nil {
			return err
		}
	}
	return nil
}

// programFindings leaves out what a later release has put on the list.
func (s *Server) programFindings(tx store.Tx, env string, res *compile.Result) ([]exposure.Finding, error) {
	all, err := listEnv[Started](tx, kindStarted, env)
	if err != nil {
		return nil, err
	}
	var out []exposure.Finding
	for _, p := range all {
		w := res.Set.Workloads[p.Workload]
		if w == nil || !s.now().Before(p.ExpiresAt) || len(w.Spec.Sandbox.Execute) == 0 {
			continue
		}
		listed := false
		for _, x := range w.Spec.Sandbox.Execute {
			b := path.Base(x)
			listed = listed || b[:min(len(b), commLen)] == p.Name
		}
		if listed {
			continue
		}
		out = append(out, exposure.Finding{
			ID: "program-" + p.Workload + "-" + p.Instance + "-" + p.Name, Kind: "unexpected-program", Subject: p.Workload, Severity: "high", SeenAt: p.LastSeen,
			Detail: fmt.Sprintf("%s started %q on %s, which is not in its sandbox.execute; last on %s", p.Workload, p.Name, p.Instance, p.LastSeen.UTC().Format("2006-01-02 15:04 UTC")),
		})
	}
	return out, nil
}
