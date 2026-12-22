package relay

// Admission of flows. While a relay has room, everybody gets what they ask
// for. Its last quarter is different: a place there goes only to those who
// hold less than their share, so that neither one organisation nor one person
// can leave the others without access.

type person struct{ tenant, subject string }

// admit takes a place for a flow, or reports that there is none for this
// caller. Every admitted flow is given back with release.
func (r *Relay) admit(tenant, subject string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := person{tenant, subject}
	total := r.flows.Load()
	if max := int64(r.MaxFlows); max > 0 {
		if total >= max {
			return false
		}
		if total >= max-max/4 {
			// Organisations are known by their connectors: one that has no
			// flow yet has a share all the same.
			if orgs, all := r.organisations(); orgs > 1 && r.byTenant[tenant]*all >= max*r.weight(tenant) {
				return false
			}
			// People are known only when they come, so there is always a
			// share for one more.
			if own := r.byPerson[p]; own > 0 && own*int64(len(r.byPerson)+1) >= max {
				return false
			}
		}
	}
	if r.byTenant == nil {
		r.byTenant, r.byPerson = map[string]int64{}, map[person]int64{}
	}
	r.byTenant[tenant]++
	r.byPerson[p]++
	r.flows.Add(1)
	return true
}

func (r *Relay) release(tenant, subject string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flows.Add(-1)
	p := person{tenant, subject}
	if r.byTenant[tenant]--; r.byTenant[tenant] <= 0 {
		delete(r.byTenant, tenant)
	}
	if r.byPerson[p]--; r.byPerson[p] <= 0 {
		delete(r.byPerson, p)
	}
}

// weight is how many shares an organisation has: one, unless set.
func (r *Relay) weight(tenant string) int64 {
	if w := r.Weights[tenant]; w > 0 {
		return int64(w)
	}
	return 1
}

// organisations counts those with a connector on this relay, and the shares
// they have together. The caller holds the lock.
func (r *Relay) organisations() (n, shares int64) {
	seen := map[string]bool{}
	for _, cs := range r.conns {
		for _, c := range cs {
			if t := c.id.Tenant; !seen[t] {
				seen[t] = true
				shares += r.weight(t)
			}
		}
	}
	return int64(len(seen)), shares
}

// joinLine gives a flow its place where bandwidth is divided; nil if it is
// not.
func (r *Relay) joinLine(tenant, subject string) *member {
	if r.Capacity <= 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.line == nil {
		r.line = newLine(float64(r.Capacity))
	}
	return r.line.join(tenant, subject, r.weight(tenant))
}
