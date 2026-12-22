package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"

	"github.com/brstic/stit/internal/netinv"
)

// inventoryNetwork reads what the cloud provider's or Docker's own tool
// answered. STIT needs no access to the account, and only the openings leave
// this computer.
func inventoryNetwork(e *Env, args []string) error {
	fs := e.flagSet("inventory network", "inventory network --site SITE --source NAME [--address IP]... [--dry-run] FILE...")
	var u userFlags
	u.register(e, fs)
	site := fs.String("site", "", "site the export belongs to")
	source := fs.String("source", "", "name of the account, region or host; a new report of the same name replaces the previous one")
	dry := fs.Bool("dry-run", false, "print what would be sent and send nothing")
	var addresses list
	fs.Var(&addresses, "address", "address of the host the exported containers run on (repeatable)")
	files, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := want(fs, files, 1, -1); err != nil {
		return err
	}
	if *site == "" || *source == "" {
		return usagef("--site and --source are required")
	}
	for _, a := range addresses {
		if _, err := netip.ParseAddr(a); err != nil {
			return usagef("--address: %v", err)
		}
	}
	var raws [][]byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		raws = append(raws, raw)
	}
	r, err := netinv.Parse(*site, *source, raws, addresses)
	if err != nil {
		return err
	}
	if *dry {
		enc := json.NewEncoder(e.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	s, err := open(e, &u)
	if err != nil {
		return err
	}
	var out map[string]any
	raw, _, err := s.call(http.MethodPut, "/v1/network-inventory", r, false, &out)
	if err != nil {
		return err
	}
	if s.json {
		s.printJSON(raw)
		return nil
	}
	for _, n := range r.Notes {
		e.errf("note: %s\n", n)
	}
	concerns := arr(out, "concerns")
	e.outf("%d openings reported; %d lead to a private service without the connector\n", len(r.Openings), len(concerns))
	if len(concerns) == 0 {
		return nil
	}
	w := s.table()
	fmt.Fprintln(w, "SERVICE\tSEVERITY\tOPENING")
	for _, c := range concerns {
		fmt.Fprintf(w, "%s\t%s\t%s\n", str(c, "service"), str(c, "severity"), str(c, "detail"))
	}
	return w.Flush()
}
