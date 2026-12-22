package policy

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/netguard"
)

// Checks that an OperationPolicy may name. The broker evaluates them against
// the authoritative record, never against what the application claims.
const (
	CheckTenant        = "tenant_matches_verified_identity"
	CheckOwner         = "owner_matches_verified_subject"
	CheckPaid          = "payment_confirmed"
	CheckNotRefunded   = "payment_not_refunded"
	CheckAmount        = "amount_within_limit"
	CheckRecipient     = "recipient_confirmed"
	CheckNotFulfilled  = "entitlement_not_yet_issued"
	CheckWorkloadMatch = "caller_is_declared_workload"
)

// KnownChecks is the closed list of check names.
var KnownChecks = map[string]bool{
	CheckTenant: true, CheckOwner: true, CheckPaid: true, CheckNotRefunded: true,
	CheckAmount: true, CheckRecipient: true, CheckNotFulfilled: true, CheckWorkloadMatch: true,
}

// Sandbox mechanisms a profile can require.
var KnownMechanisms = map[string]bool{
	"no_new_privs": true, "no_exec_memory": true, "rlimits": true, "landlock": true, "landlock_net": true,
	"seccomp": true, "dedicated_user": true, "microvm": true,
	"private_network": true, "cpu_limit": true, "disk_limit": true, "log_limit": true,
}

// DefaultRequire lists the mechanisms each profile needs when the workload
// does not say otherwise.
func DefaultRequire(profile string) []string {
	switch profile {
	case "compatible":
		return []string{"no_new_privs", "rlimits"}
	case "isolated":
		return []string{"no_new_privs", "rlimits", "landlock", "seccomp"}
	case "ephemeral":
		return []string{"no_new_privs", "rlimits", "landlock", "seccomp", "microvm"}
	}
	return nil
}

var (
	nameRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	operationRE = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	audienceRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{1,126}$`)
	digestRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostRE      = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	principalRE = regexp.MustCompile(`^(user|group|role|workload|agent):[A-Za-z0-9][A-Za-z0-9._@-]{0,126}$`)
	clockRE     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// Principal aliases.
const (
	PrincipalCustomer         = "authenticated-customer"
	PrincipalAnyAuthenticated = "any-authenticated"
)

// ValidPrincipal reports whether p is a well formed principal selector.
func ValidPrincipal(p string) bool {
	return p == PrincipalCustomer || p == PrincipalAnyAuthenticated || principalRE.MatchString(p)
}

var (
	enumProtocol       = set("tcp", "http", "https", "ssh", "postgres", "mysql", "redis", ProtocolUDP, ProtocolModbus)
	enumExposure       = set("private", "public")
	enumClassification = set("public", "internal", "confidential", "restricted")
	enumRuntime        = set("php-fpm", "node", "jvm", "python", "native", "other")
	enumProfile        = set("compatible", "isolated", "ephemeral")
	enumAccess         = set("read", "write", "admin", "sign", "send", "execute")
	enumVia            = set("direct", "broker")
	enumScope          = set("all", "tenant", "object")
	enumProbeKind      = set("read", "write", "connect_unix", "connect_tcp", "exec")
	enumExpect         = set("allowed", "denied")
	enumRisk           = set("low", "medium", "high")
	enumMethod         = set("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
	enumMatch          = set("exact", "prefix", "template")
	enumModbusTable    = set("coils", "discrete-inputs", "holding-registers", "input-registers")
	enumSQLGroup       = set("read", "write", "ddl", "admin")
	enumAuth           = set("anonymous", "authenticated")
	enumDay            = set("mon", "tue", "wed", "thu", "fri", "sat", "sun")
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[s] = true
	}
	return m
}

// Paths that must never be visible to an application in any mode.
var forbiddenPaths = []string{
	"/var/run/docker.sock", "/run/docker.sock", "/run/containerd", "/run/crio",
	"/proc/kcore", "/proc/sysrq-trigger", "/dev/mem", "/dev/kmem", "/dev/kvm",
	"/root", "/etc/shadow", "/etc/sudoers", "/etc/ssh",
	"/run/stit", "/var/lib/stit", "/etc/stit", "/var/lib/kubelet", "/var/run/secrets/kubernetes.io",
}

// Names that resolve to cloud metadata services.
var metadataHosts = set("metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal", "metadata.azure.internal")

// Host suffixes that serve content controlled by many unrelated customers. An
// allowed domain of this kind is a wide channel, not a narrow one.
var sharedHostSuffixes = []string{
	"amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "github.io",
	"githubusercontent.com", "cloudfront.net", "herokuapp.com", "pages.dev", "workers.dev",
	"ngrok.io", "ngrok-free.app", "web.app", "firebaseio.com", "azurewebsites.net", "pastebin.com",
}

// General purpose provider APIs: access to the whole API is far more than
// "may send this one template to a confirmed recipient".
var providerAPIHosts = set("api.sendgrid.com", "api.mailgun.net", "api.postmarkapp.com", "api.twilio.com", "api.stripe.com", "slack.com", "api.telegram.org", "discord.com")

var genericOperation = regexp.MustCompile(`^(sql|exec|shell|raw|eval|query|command|cmd)\.|\.(raw|any|exec|eval|sql|query)$`)

// Maximum values the platform enforces regardless of tenant policy.
const (
	MaxOperationTTLSeconds   = 300
	MaxTestCases             = 500
	MaxSessionSeconds        = 12 * 3600
	MaxCriticalSessionSecond = 3600
)

type compiler struct {
	set    *Set
	issues []Issue
}

func (c *compiler) err(code, ref, format string, a ...any) {
	c.issues = append(c.issues, Issue{Severity: SeverityError, Code: code, Ref: ref, Message: fmt.Sprintf(format, a...)})
}

func (c *compiler) warn(code, ref, format string, a ...any) {
	c.issues = append(c.issues, Issue{Severity: SeverityWarning, Code: code, Ref: ref, Message: fmt.Sprintf(format, a...)})
}

// Compile validates a draft for one tenant and environment and returns the
// compiled set together with every issue found. The set must only be used
// when HasErrors(issues) is false.
func Compile(tenant, environment string, d *Draft) (*Set, []Issue) {
	c := &compiler{set: &Set{
		Tenant: tenant, Environment: environment,
		Services: map[string]*Service{}, Workloads: map[string]*Workload{}, Egress: map[string]*EgressPolicy{},
	}}
	if !nameRE.MatchString(tenant) || !nameRE.MatchString(environment) {
		c.err("invalid_scope", "", "tenant and environment must be lowercase names")
	}
	seen := map[string]bool{}
	meta := func(kind string, m Metadata) (string, bool) {
		ref := kind + "/" + m.Name
		ok := true
		if !nameRE.MatchString(m.Name) {
			c.err("invalid_name", ref, "name must match %s", nameRE)
			ok = false
		}
		// A document for another tenant or environment never becomes part of
		// this set: production and test identities must not overlap.
		if m.Tenant != tenant || m.Environment != environment {
			c.err("scope_mismatch", ref, "document belongs to %s/%s, publication is for %s/%s", m.Tenant, m.Environment, tenant, environment)
			ok = false
		}
		if seen[ref] {
			c.err("duplicate", ref, "defined more than once")
			ok = false
		}
		seen[ref] = true
		return ref, ok
	}

	for _, w := range d.Workloads {
		ref, ok := meta(KindWorkload, w.Metadata)
		c.workload(ref, w)
		if ok {
			c.set.Workloads[w.Metadata.Name] = w
		}
	}
	for _, s := range d.Services {
		ref, ok := meta(KindService, s.Metadata)
		c.service(ref, s)
		if ok {
			c.set.Services[s.Metadata.Name] = s
		}
	}
	for _, s := range d.Services {
		if s.Spec.Workload != "" {
			if _, ok := c.set.Workloads[s.Spec.Workload]; !ok {
				c.err("unknown_reference", KindService+"/"+s.Metadata.Name, "workload %q is not defined", s.Spec.Workload)
			}
		}
	}
	for _, m := range d.Denies {
		ref, ok := meta(KindMandatoryDeny, m.Metadata)
		sp := m.Spec
		if len(sp.Principals)+len(sp.Workloads)+len(sp.Operations)+len(sp.Services)+len(sp.Resources) == 0 {
			c.err("deny_matches_everything", ref, "a mandatory deny needs at least one selector")
			ok = false
		}
		if strings.TrimSpace(sp.Reason) == "" {
			c.err("missing_field", ref, "reason is required")
		}
		if ok {
			c.set.Denies = append(c.set.Denies, m)
		}
	}
	for _, t := range d.Tests {
		ref, ok := meta(KindPolicyTest, t.Metadata)
		c.test(ref, t)
		if ok {
			c.set.Tests = append(c.set.Tests, t)
		}
	}
	for _, a := range d.Access {
		ref, ok := meta(KindAccessPolicy, a.Metadata)
		c.access(ref, a)
		if ok {
			c.set.Access = append(c.set.Access, a)
		}
	}
	opKeys := map[string]string{}
	for _, o := range d.Operations {
		ref, ok := meta(KindOperationPolicy, o.Metadata)
		c.operation(ref, o)
		key := o.Spec.Workload + "|" + o.Spec.Principal + "|" + o.Spec.Operation + "|" + o.Spec.Resource
		if prev, dup := opKeys[key]; dup {
			c.err("conflict", ref, "same workload, principal, operation and resource as %s; the outcome would depend on evaluation order", prev)
			ok = false
		}
		opKeys[key] = ref
		if ok {
			c.set.Operations = append(c.set.Operations, o)
		}
	}
	routeKeys := map[string]string{}
	for _, r := range d.Routes {
		ref, ok := meta(KindRoutePolicy, r.Metadata)
		c.route(ref, r, routeKeys)
		if ok {
			c.set.Routes = append(c.set.Routes, r)
		}
	}
	for _, e := range d.Egress {
		ref, ok := meta(KindEgressPolicy, e.Metadata)
		c.egress(ref, e)
		if prev, dup := c.set.Egress[e.Spec.Workload]; dup && ok {
			c.err("conflict", ref, "workload %q already has egress policy %s", e.Spec.Workload, prev.Metadata.Name)
			ok = false
		}
		if ok {
			c.set.Egress[e.Spec.Workload] = e
		}
	}
	c.cross()

	sort.SliceStable(c.issues, func(i, j int) bool {
		if c.issues[i].Severity != c.issues[j].Severity {
			return c.issues[i].Severity == SeverityError
		}
		return false
	})
	return c.set, c.issues
}

func (c *compiler) enum(ref, field, v string, allowed map[string]bool) {
	if !allowed[v] {
		opts := make([]string, 0, len(allowed))
		for k := range allowed {
			opts = append(opts, k)
		}
		sort.Strings(opts)
		c.err("invalid_value", ref, "%s %q is not one of %s", field, v, strings.Join(opts, ", "))
	}
}

func (c *compiler) service(ref string, s *Service) {
	sp := s.Spec
	if sp.Owner == "" {
		c.err("missing_field", ref, "owner is required: every service has a named owner")
	}
	if !nameRE.MatchString(sp.Site) {
		c.err("invalid_value", ref, "site %q is not a valid name", sp.Site)
	}
	c.enum(ref, "protocol", sp.Protocol, enumProtocol)
	c.enum(ref, "exposure", sp.Exposure, enumExposure)
	if sp.Protocol == ProtocolUDP && sp.Exposure != "private" {
		c.err("invalid_value", ref, "a udp service is private: it is reached through the connector, the gateway serves HTTP")
	}
	c.enum(ref, "classification", sp.Classification, enumClassification)
	if sp.Exposure == "private" || sp.Destination != "" {
		c.destination(ref, sp.Destination)
	}
	if sp.Exposure == "public" && sp.Critical && sp.Workload == "" {
		c.warn("critical_public_without_workload", ref, "a critical public service should name the workload that serves it")
	}
	l := sp.Limits
	if l.MaxFlowsPerSession < 0 || l.MaxFlowsPerSession > 256 || l.IdleTimeoutSeconds < 0 || l.IdleTimeoutSeconds > 86400 || l.ConnectTimeoutSeconds < 0 || l.ConnectTimeoutSeconds > 60 {
		c.err("invalid_value", ref, "limits out of range")
	}
	if (sp.Modbus != nil) != (sp.Protocol == ProtocolModbus) {
		c.err("invalid_value", ref, "protocol modbus and spec.modbus go together: what may be read has to be said")
	}
	if m := sp.Modbus; m != nil {
		if sp.Exposure != "private" {
			c.err("invalid_value", ref, "a modbus service is private")
		}
		if len(m.Units) == 0 || len(m.Read) == 0 {
			c.err("missing_field", ref, "modbus needs units and read")
		}
		for _, u := range m.Units {
			// 0 is every unit at once; 255 is a device without units.
			if u < 1 || u > 247 && u != 255 {
				c.err("invalid_value", ref, "modbus.units: %d is not a unit (1 to 247, or 255)", u)
			}
		}
		for _, r := range m.Read {
			c.enum(ref, "modbus.read.table", r.Table, enumModbusTable)
			if r.From < 0 || r.Count < 1 || r.Count > 65536 || r.From+r.Count > 65536 {
				c.err("invalid_value", ref, "modbus.read: %d values from %d do not fit a table of 65536", r.Count, r.From)
			}
		}
		if m.MaxRequestsPerSecond < 1 || m.MaxRequestsPerSecond > 1000 {
			c.err("invalid_value", ref, "modbus.maxRequestsPerSecond must be between 1 and 1000")
		}
	}
	if q := sp.SQL; q != nil {
		if sp.Protocol != "postgres" || sp.Exposure != "private" {
			c.err("invalid_value", ref, "sql applies to private services with protocol postgres")
		}
		if len(q.Groups) == 0 {
			c.err("missing_field", ref, "sql.groups must name at least one group")
		}
		seen := map[string]bool{}
		for _, g := range q.Groups {
			c.enum(ref, "sql.groups", g, enumSQLGroup)
			if seen[g] {
				c.err("invalid_value", ref, "sql.groups names %q twice", g)
			}
			seen[g] = true
		}
		if q.MaxRows < 1 || q.MaxRowsPerConnection < q.MaxRows || q.MaxBytesPerConnection < 1 {
			c.err("invalid_value", ref, "sql needs maxRows, maxRowsPerConnection (at least maxRows) and maxBytesPerConnection")
		}
		if q.StatementTimeoutSeconds < 1 || q.StatementTimeoutSeconds > 3600 {
			c.err("invalid_value", ref, "sql.statementTimeoutSeconds must be between 1 and 3600")
		}
	}
}

func (c *compiler) destination(ref, dest string) {
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		c.err("invalid_value", ref, "destination %q must be host:port", dest)
		return
	}
	if p, err := strconv.Atoi(portStr); err != nil || p < 1 || p > 65535 {
		c.err("invalid_value", ref, "destination port %q is invalid", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		switch netguard.Classify(ip) {
		case netguard.Loopback, netguard.Private, netguard.CGNAT, netguard.Public:
		default:
			c.err("forbidden_destination", ref, "destination %s is a %s address", host, netguard.Classify(ip))
		}
		return
	}
	lower := strings.ToLower(host)
	if metadataHosts[lower] {
		c.err("forbidden_destination", ref, "destination %s is a cloud metadata endpoint", host)
		return
	}
	if lower != "localhost" && !hostRE.MatchString(lower) && !nameRE.MatchString(lower) {
		c.err("invalid_value", ref, "destination host %q is not a valid name", host)
	}
}

func cleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && path.Clean(p) == p
}

func within(child, parent string) bool {
	if parent == "/" {
		return true
	}
	return child == parent || strings.HasPrefix(child, parent+"/")
}

func (c *compiler) workload(ref string, w *Workload) {
	sp := w.Spec
	if sp.Owner == "" {
		c.err("missing_field", ref, "owner is required")
	}
	if !nameRE.MatchString(sp.Site) {
		c.err("invalid_value", ref, "site %q is not a valid name", sp.Site)
	}
	c.enum(ref, "runtime", sp.Runtime, enumRuntime)
	c.enum(ref, "profile", sp.Profile, enumProfile)
	if sp.OnWeakIsolation != "" {
		c.enum(ref, "onWeakIsolation", sp.OnWeakIsolation, set("report", "revoke"))
	}
	if !digestRE.MatchString(sp.ImageDigest) {
		c.err("invalid_value", ref, "imageDigest must be sha256:<64 hex>; evidence is tied to an exact image")
	}
	sb := sp.Sandbox
	if sb.Limits.MemoryMiB <= 0 || sb.Limits.MaxProcesses <= 0 {
		c.err("missing_limits", ref, "sandbox.limits.memoryMiB and maxProcesses are mandatory")
	}
	if sb.Limits.MemoryMiB > 1<<20 || sb.Limits.MaxProcesses > 1<<16 || sb.Limits.CPUPercent < 0 || sb.Limits.CPUPercent > 6400 {
		c.err("invalid_value", ref, "sandbox.limits out of range")
	}
	all := map[string][]string{"readOnly": sb.ReadOnly, "readWrite": sb.ReadWrite, "execute": sb.Execute}
	for field, list := range all {
		for _, p := range list {
			if !cleanAbs(p) {
				c.err("invalid_value", ref, "sandbox.%s path %q must be absolute and normalised", field, p)
				continue
			}
			if p == "/" {
				c.err("forbidden_host_access", ref, "sandbox.%s shares the root directory with the application", field)
				continue
			}
			for _, f := range forbiddenPaths {
				if within(p, f) || within(f, p) {
					c.err("forbidden_host_access", ref, "sandbox.%s path %q exposes %s", field, p, f)
				}
			}
		}
	}
	// Code and dependencies are read only: nothing writable may contain, or
	// sit inside, something executable.
	for _, rw := range sb.ReadWrite {
		for _, x := range sb.Execute {
			if within(x, rw) || within(rw, x) {
				c.err("forbidden_writable_code", ref, "writable path %q overlaps executable path %q", rw, x)
			}
		}
		for _, ro := range sb.ReadOnly {
			if within(ro, rw) {
				c.err("forbidden_writable_code", ref, "writable path %q contains read-only path %q", rw, ro)
			}
		}
	}
	for _, p := range append(append([]int{}, sb.ConnectTCP...), sb.BindTCP...) {
		if p < 1 || p > 65535 {
			c.err("invalid_value", ref, "sandbox port %d is invalid", p)
		}
	}
	for _, m := range sb.Require {
		if !KnownMechanisms[m] {
			c.err("invalid_value", ref, "sandbox.require %q is not a known mechanism", m)
		}
	}
	for m, n := range map[string]int{"cpu_limit": sb.Limits.CPUPercent, "disk_limit": sb.Limits.DiskMiB, "log_limit": sb.Limits.LogMiB} {
		if n <= 0 && slices.Contains(sb.Require, m) {
			c.err("missing_limits", ref, "sandbox.require %s needs its limit in sandbox.limits", m)
		}
	}
	if sb.User != nil && (sb.User.UID <= 0 || sb.User.GID <= 0) {
		c.err("forbidden_root", ref, "sandbox.user must be a dedicated non-root account")
	}
	if sb.AllowJIT && slices.Contains(sb.Require, "no_exec_memory") {
		c.err("invalid_value", ref, "sandbox.require no_exec_memory contradicts allowJit")
	}
	if sb.Limits.DiskMiB > 0 {
		switch {
		case sp.Profile == "ephemeral":
		case sb.User == nil:
			c.err("missing_field", ref, "limits.diskMiB needs sandbox.user: the limit is kept as the quota of that account")
		default:
			c.warn("limit_needs_quotas", ref, "limits.diskMiB is a quota: every file system the workload writes to must enforce user quotas; with disk_limit in sandbox.require the launcher does not start the workload otherwise")
		}
	}
	if !sb.AllowJIT && (sp.Runtime == "node" || sp.Runtime == "jvm") {
		c.warn("jit_runtime_without_jit", ref, "runtime %s compiles code at run time; the ban on executable memory will break it; set allowJit", sp.Runtime)
	}
	if sp.Profile == "ephemeral" && (sp.Runtime == "php-fpm" || sp.Runtime == "jvm") {
		c.warn("ephemeral_long_running", ref, "the ephemeral profile is meant for short jobs, not long running %s services", sp.Runtime)
	}
	require := sb.Require
	if len(require) == 0 {
		require = DefaultRequire(sp.Profile)
	}
	for _, m := range require {
		if m == "microvm" && len(sb.ConnectTCP)+len(sb.BindTCP) > 0 {
			c.err("microvm_no_network", ref, "a workload in its own virtual machine has no network; remove the TCP ports or choose the isolated profile")
		}
		if m == "private_network" && len(sb.ConnectTCP)+len(sb.BindTCP) > 0 {
			c.err("private_network_no_ports", ref, "a private network leads nowhere; remove the TCP ports and use Unix sockets, or leave out private_network")
		}
	}
	seenProbe := map[string]bool{}
	for _, p := range sp.Probes {
		pref := ref + " probe " + p.ID
		if p.ID == "" || seenProbe[p.ID] {
			c.err("invalid_value", ref, "probe ids must be unique and non-empty")
		}
		seenProbe[p.ID] = true
		c.enum(pref, "kind", p.Kind, enumProbeKind)
		c.enum(pref, "expect", p.Expect, enumExpect)
		switch p.Kind {
		case "connect_tcp":
			if _, err := netip.ParseAddrPort(p.Address); err != nil {
				c.err("invalid_value", pref, "address must be ip:port")
			}
		default:
			if !cleanAbs(p.Path) {
				c.err("invalid_value", pref, "path must be absolute and normalised")
			}
		}
	}
	for i, h := range sp.Holds {
		href := fmt.Sprintf("%s holds[%d]", ref, i)
		if h.Resource == "" {
			c.err("missing_field", href, "resource is required")
		}
		if len(h.Access) == 0 {
			c.err("missing_field", href, "access is required")
		}
		for _, a := range h.Access {
			c.enum(href, "access", a, enumAccess)
		}
		c.enum(href, "via", h.Via, enumVia)
		c.enum(href, "scope", h.Scope, enumScope)
		if h.Via == "direct" && (strings.HasPrefix(h.Resource, "key:") || strings.HasPrefix(h.Resource, "secret:")) {
			c.warn("direct_secret_holding", href, "%s lives inside the process; a takeover of the process is a takeover of the secret", h.Resource)
		}
	}
}

// BreakGlassRule is the rule name carried by emergency grants. No policy
// document may take it: it must never be something a release can define.
const BreakGlassRule = "break-glass"

func (c *compiler) access(ref string, a *AccessPolicy) {
	if a.Metadata.Name == BreakGlassRule {
		c.err("reserved_name", ref, "the name %q is reserved for emergency access", BreakGlassRule)
	}
	sp := a.Spec
	svc, ok := c.set.Services[sp.Service]
	if !ok {
		c.err("unknown_reference", ref, "service %q is not defined", sp.Service)
	} else if svc.Spec.Exposure != "private" {
		c.err("invalid_value", ref, "service %q is public; AccessPolicy applies to private services", sp.Service)
	}
	if len(sp.Principals) == 0 {
		c.err("missing_field", ref, "principals is required")
	}
	for _, p := range sp.Principals {
		if p == PrincipalAnyAuthenticated || strings.Contains(p, "*") {
			c.err("forbidden_wildcard_principal", ref, "private access must name its principals, %q is too broad", p)
		} else if !ValidPrincipal(p) {
			c.err("invalid_value", ref, "principal %q is malformed", p)
		}
	}
	if sp.MaxSessionSeconds < 1 || sp.MaxSessionSeconds > MaxSessionSeconds {
		c.err("invalid_value", ref, "maxSessionSeconds must be between 1 and %d", MaxSessionSeconds)
	}
	if sp.OnDependencyFailure != "deny" {
		c.err("forbidden_fail_open", ref, "onDependencyFailure must be deny")
	}
	if sp.MaxRisk != "" {
		c.enum(ref, "maxRisk", sp.MaxRisk, enumRisk)
	}
	if sp.RequireFreshAuthSeconds < 0 {
		c.err("invalid_value", ref, "requireFreshAuthSeconds must not be negative")
	}
	if w := sp.Window; w != nil {
		if !clockRE.MatchString(w.From) || !clockRE.MatchString(w.To) {
			c.err("invalid_value", ref, "window.from and window.to must be HH:MM")
		}
		if _, err := time.LoadLocation(w.Timezone); err != nil || w.Timezone == "" || w.Timezone == "Local" {
			c.err("invalid_value", ref, "window.timezone %q is unknown", w.Timezone)
		}
		for _, d := range w.Days {
			c.enum(ref, "window.days", d, enumDay)
		}
	}
	if ok && svc.Spec.Critical {
		if sp.MaxSessionSeconds > MaxCriticalSessionSecond {
			c.err("critical_session_too_long", ref, "sessions to critical service %q are limited to %d seconds", sp.Service, MaxCriticalSessionSecond)
		}
		if !sp.RequireDevice {
			c.err("critical_requires_device", ref, "critical service %q requires a verified device", sp.Service)
		}
	} else if !sp.RequireDevice {
		c.warn("no_device_check", ref, "a stolen password alone opens this service; consider requireDevice")
	}
}

func (c *compiler) operation(ref string, o *OperationPolicy) {
	sp := o.Spec
	if _, ok := c.set.Workloads[sp.Workload]; !ok {
		c.err("unknown_reference", ref, "workload %q is not defined", sp.Workload)
	}
	if !ValidPrincipal(sp.Principal) {
		c.err("invalid_value", ref, "principal %q is malformed", sp.Principal)
	}
	if !operationRE.MatchString(sp.Operation) {
		c.err("invalid_value", ref, "operation %q must look like noun.verb", sp.Operation)
	} else if genericOperation.MatchString(sp.Operation) {
		c.err("forbidden_generic_operation", ref, "operation %q is a generic channel; a broker only accepts named business operations", sp.Operation)
	}
	if sp.Resource == "" || strings.Contains(sp.Resource, "*") {
		c.err("forbidden_generic_operation", ref, "resource must be one named type, not %q", sp.Resource)
	}
	hasTenant, hasOwner := false, false
	for _, ch := range sp.Checks {
		if !KnownChecks[ch] {
			c.err("unknown_check", ref, "check %q is not defined", ch)
		}
		hasTenant = hasTenant || ch == CheckTenant
		hasOwner = hasOwner || ch == CheckOwner
	}
	if !hasTenant {
		c.err("forbidden_cross_tenant", ref, "every operation must include %s", CheckTenant)
	}
	if sp.Principal == PrincipalCustomer && !hasOwner {
		c.warn("customer_without_owner_check", ref, "customers can reach every %s of their tenant; add %s unless that is intended", sp.Resource, CheckOwner)
	}
	g := sp.Grant
	if !audienceRE.MatchString(g.Audience) {
		c.err("invalid_value", ref, "grant.audience %q is malformed", g.Audience)
	}
	if g.TTLSeconds < 1 || g.TTLSeconds > MaxOperationTTLSeconds {
		c.err("invalid_value", ref, "grant.ttlSeconds must be between 1 and %d", MaxOperationTTLSeconds)
	}
	if g.MaxUses < 1 || g.MaxUses > 100 {
		c.err("invalid_value", ref, "grant.maxUses must be between 1 and 100")
	}
	if !g.BindToClientKey {
		c.err("forbidden_bearer_grant", ref, "grant.bindToClientKey must be true; bearer grants are not issued")
	}
	if sp.Binding && g.MaxUses != 1 {
		c.err("binding_single_use", ref, "a binding operation must use single-use grants")
	}
	if sp.OnDependencyFailure != "deny" {
		c.err("forbidden_fail_open", ref, "onDependencyFailure must be deny")
	}
	if sp.DeferSeconds < 0 || sp.DeferSeconds > 3600 {
		c.err("invalid_value", ref, "deferSeconds must be between 0 and 3600")
	}
	if sp.DeferSeconds > 0 && !sp.Binding {
		c.err("invalid_value", ref, "deferSeconds needs binding: only an effect tied to an intent can be asked about later")
	}
	b := sp.Budgets
	if b.PrincipalPerMinute < 1 || b.TenantPerMinute < 1 {
		c.err("missing_budget", ref, "budgets.principalPerMinute and tenantPerMinute are mandatory")
	}
	if b.TenantPerMinute < b.PrincipalPerMinute {
		c.err("invalid_value", ref, "tenant budget is smaller than the principal budget")
	}
	if b.Cost < 0 || b.Cost > 10000 || b.ServicePerMinute < 0 {
		c.err("invalid_value", ref, "budgets out of range")
	}
	if b.Cost > 0 && b.PrincipalPerMinute > 0 && b.Cost > b.PrincipalPerMinute {
		c.err("invalid_value", ref, "one operation costs more than the whole principal budget")
	}
	if isReadOperation(sp.Operation) {
		if sp.Result.MaxRows < 1 || len(sp.Result.Fields) == 0 {
			c.err("unbounded_result", ref, "a read operation must declare result.maxRows and result.fields")
		}
	}
	l := sp.Limits
	if l.MaxAmount < 0 || l.ApprovalAbove < 0 || l.TenantAmountPerDay < 0 {
		c.err("invalid_value", ref, "limits must not be negative")
	}
	needsAmount := false
	for _, ch := range sp.Checks {
		needsAmount = needsAmount || ch == CheckAmount
	}
	if needsAmount && l.MaxAmount == 0 {
		c.err("missing_field", ref, "%s needs limits.maxAmount", CheckAmount)
	}
	if l.ApprovalAbove > 0 {
		switch {
		case l.Approver == "":
			c.err("missing_field", ref, "limits.approvalAbove needs limits.approver: who confirms the large amounts")
		case l.Approver == sp.Principal:
			c.err("invalid_value", ref, "limits.approver must differ from the principal that asks for the operation")
		case !strings.HasPrefix(l.Approver, "role:") && !strings.HasPrefix(l.Approver, "group:") && !strings.HasPrefix(l.Approver, "user:"):
			c.err("invalid_value", ref, "limits.approver must be a role:, group: or user: principal")
		}
	} else if l.Approver != "" {
		c.err("invalid_value", ref, "limits.approver has no effect without limits.approvalAbove")
	}
}

func isReadOperation(op string) bool {
	for _, suffix := range []string{".read", ".list", ".search", ".export", ".get"} {
		if strings.HasSuffix(op, suffix) {
			return true
		}
	}
	return false
}

func (c *compiler) route(ref string, r *RoutePolicy, keys map[string]string) {
	sp := r.Spec
	if _, ok := c.set.Workloads[sp.Workload]; !ok {
		c.err("unknown_reference", ref, "workload %q is not defined", sp.Workload)
	}
	if len(sp.Hosts) == 0 {
		c.err("missing_field", ref, "hosts is required")
	}
	for _, h := range sp.Hosts {
		if !hostRE.MatchString(h) || strings.HasPrefix(h, "*.") {
			c.err("invalid_value", ref, "host %q must be an exact lowercase host name", h)
		}
	}
	l := sp.Limits
	if l.MaxHeaderBytes < 256 || l.MaxHeaderBytes > 1<<20 || l.MaxBodyBytes < 0 || l.HeaderTimeoutMillis < 50 || l.HeaderTimeoutMillis > 60000 {
		c.err("missing_limits", ref, "limits.maxHeaderBytes, maxBodyBytes and headerTimeoutMillis are mandatory and bounded")
	}
	if sp.Budgets.ClientPerMinute < 1 || sp.Budgets.ServicePerMinute < 1 {
		c.err("missing_budget", ref, "budgets.clientPerMinute and servicePerMinute are mandatory")
	}
	if len(sp.Routes) == 0 {
		c.err("missing_field", ref, "at least one route is required")
	}
	ids := map[string]bool{}
	for i := range sp.Routes {
		rt := &sp.Routes[i]
		rref := ref + " route " + rt.ID
		if !nameRE.MatchString(rt.ID) || ids[rt.ID] {
			c.err("invalid_value", ref, "route ids must be unique names (got %q)", rt.ID)
		}
		ids[rt.ID] = true
		if rt.Match == "" {
			rt.Match = "exact"
		}
		c.enum(rref, "match", rt.Match, enumMatch)
		c.enum(rref, "auth", rt.Auth, enumAuth)
		if !validRoutePath(rt.Path, rt.Match) {
			c.err("invalid_value", rref, "path %q must be absolute and already normalised", rt.Path)
		}
		if len(rt.Methods) == 0 {
			c.err("missing_field", rref, "methods is required")
		}
		body := false
		for _, m := range rt.Methods {
			c.enum(rref, "method", m, enumMethod)
			body = body || m == "POST" || m == "PUT" || m == "PATCH"
			for _, h := range sp.Hosts {
				key := h + " " + m + " " + rt.Match + " " + rt.Path
				if prev, dup := keys[key]; dup {
					c.err("conflict", rref, "%s %s on %s is already defined by %s", m, rt.Path, h, prev)
				}
				keys[key] = rref
			}
		}
		if rt.Auth == "anonymous" && (rt.Sensitive || rt.Principal != "") {
			c.err("forbidden_anonymous_sensitive", rref, "a sensitive route cannot be anonymous")
		}
		if rt.Principal != "" && !ValidPrincipal(rt.Principal) {
			c.err("invalid_value", rref, "principal %q is malformed", rt.Principal)
		}
		if rt.Cost < 0 || rt.Cost > 10000 || rt.MaxBodyBytes < 0 {
			c.err("invalid_value", rref, "cost or maxBodyBytes out of range")
		}
		if rt.Static && (body || rt.Request != nil) {
			c.err("invalid_value", rref, "a static route only serves GET and HEAD")
		}
		if rt.Request != nil {
			if err := rt.Request.Compile(); err != nil {
				c.err("invalid_schema", rref, "request schema: %v", err)
			}
		}
		if rt.Response != nil {
			if err := rt.Response.Compile(); err != nil {
				c.err("invalid_schema", rref, "response schema: %v", err)
			}
		}
		switch rt.Contract {
		case "", "enforce":
		case "report":
			if rt.Request == nil && rt.Response == nil {
				c.err("missing_field", rref, "contract: report needs a request or response schema to report against")
			}
			if rt.Sensitive {
				c.err("contract_not_enforced", rref, "a sensitive route must enforce its contract")
			}
		default:
			c.err("invalid_value", rref, "contract must be enforce or report (got %q)", rt.Contract)
		}
		if body && rt.Request == nil && rt.Upload == nil && rt.Webhook == nil {
			c.warn("route_without_schema", rref, "accepts a body without a positive schema; run it in simulation and add one")
		}
		if w := rt.Webhook; w != nil && (w.SignatureHeader == "" || w.SecretRef == "") {
			c.err("missing_field", rref, "webhook needs signatureHeader and secretRef")
		}
		if ws := rt.WebSocket; ws != nil && (ws.MaxSeconds < 1 || ws.MaxMessages < 1 || ws.MaxMessageBytes < 1) {
			c.err("missing_limits", rref, "websocket needs maxSeconds, maxMessages and maxMessageBytes")
		}
		if u := rt.Upload; u != nil && (u.MaxBytes < 1 || len(u.ContentTypes) == 0) {
			c.err("missing_limits", rref, "upload needs maxBytes and contentTypes")
		}
	}
}

// test checks the form of a PolicyTest. Whether its cases hold is for the
// decision engine to say (compile.Tested).
func (c *compiler) test(ref string, t *PolicyTest) {
	if t.Spec.At != "" {
		if _, err := time.Parse(time.RFC3339, t.Spec.At); err != nil {
			c.err("invalid_value", ref, "at must be a time such as %s", DefaultTestTime)
		}
	}
	if len(t.Spec.Cases) == 0 {
		c.err("missing_field", ref, "at least one case is required")
	}
	if len(t.Spec.Cases) > MaxTestCases {
		c.err("invalid_value", ref, "more than %d cases", MaxTestCases)
	}
	names := map[string]bool{}
	for _, tc := range t.Spec.Cases {
		cref := ref + " case " + strconv.Quote(tc.Name)
		if strings.TrimSpace(tc.Name) == "" || len(tc.Name) > 200 || names[tc.Name] {
			c.err("invalid_value", cref, "every case needs a name of its own")
		}
		names[tc.Name] = true
		asked := 0
		for _, is := range []bool{tc.Access != nil, tc.Operation != nil, tc.Route != nil, tc.Egress != nil} {
			if is {
				asked++
			}
		}
		if asked != 1 {
			c.err("invalid_value", cref, "exactly one of access, operation, route and egress is required")
		}
		switch tc.Expect {
		case "allow", "deny":
		case "approval":
			if tc.Operation == nil {
				c.err("invalid_value", cref, "only an operation can need an approval")
			}
		default:
			c.err("invalid_value", cref, "expect must be allow, deny or approval (got %q)", tc.Expect)
		}
		if tc.Reason != "" && tc.Expect != "deny" {
			c.err("invalid_value", cref, "a reason goes with expect: deny")
		}
		if as := tc.As; as != nil {
			if as.Subject == "" {
				c.err("missing_field", cref, "as.subject is required")
			}
			if as.Risk != "" {
				c.enum(cref, "as.risk", as.Risk, enumRisk)
			}
			if as.SignedInSecondsAgo < 0 {
				c.err("invalid_value", cref, "as.signedInSecondsAgo must not be negative")
			}
			if tc.Egress != nil {
				c.err("invalid_value", cref, "egress is decided for the workload; it has no caller")
			}
		}
	}
}

func validRoutePath(p, match string) bool {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "%?#\\ ") || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
		if strings.ContainsAny(seg, "{}") {
			if match != "template" || !strings.HasPrefix(seg, "{") || !strings.HasSuffix(seg, "}") || len(seg) < 3 {
				return false
			}
		}
	}
	return true
}

func (c *compiler) egress(ref string, e *EgressPolicy) {
	sp := e.Spec
	if _, ok := c.set.Workloads[sp.Workload]; !ok {
		c.err("unknown_reference", ref, "workload %q is not defined", sp.Workload)
	}
	for i, r := range sp.Allow {
		rref := fmt.Sprintf("%s allow[%d]", ref, i)
		if (r.Service == "") == (r.Host == "") {
			c.err("invalid_value", rref, "exactly one of service or host is required")
			continue
		}
		if r.PerMinute < 0 {
			c.err("invalid_value", rref, "perMinute must not be negative")
		}
		for _, m := range r.Methods {
			c.enum(rref, "method", m, enumMethod)
		}
		for _, p := range r.Paths {
			if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
				c.err("invalid_value", rref, "path %q must be absolute", p)
			}
		}
		if r.Service != "" {
			if svc, ok := c.set.Services[r.Service]; !ok {
				c.err("unknown_reference", rref, "service %q is not defined", r.Service)
			} else if svc.Spec.Protocol == ProtocolUDP {
				c.err("udp_egress", rref, "service %q is udp; workloads connect out over TCP only", r.Service)
			} else if svc.Spec.Protocol == ProtocolModbus {
				c.err("modbus_egress", rref, "service %q is a device: past the connector nobody keeps a workload from writing to it", r.Service)
			}
			if len(r.Ports) > 0 {
				c.err("invalid_value", rref, "ports come from the service registry, not from the rule")
			}
			continue
		}
		if len(r.Ports) == 0 {
			c.err("missing_field", rref, "ports is required for a host rule")
		}
		for _, p := range r.Ports {
			if p < 1 || p > 65535 {
				c.err("invalid_value", rref, "port %d is invalid", p)
			}
		}
		host := strings.ToLower(r.Host)
		if ip, err := netip.ParseAddr(host); err == nil {
			switch {
			case netguard.Protected(ip):
				c.err("forbidden_egress_destination", rref, "%s is a %s address", host, netguard.Classify(ip))
			case netguard.Internal(ip):
				c.err("forbidden_egress_destination", rref, "%s is internal; internal destinations must be registered services", host)
			}
			continue
		}
		if metadataHosts[host] || host == "localhost" {
			c.err("forbidden_egress_destination", rref, "%s is not an acceptable destination", host)
			continue
		}
		if !hostRE.MatchString(host) {
			c.err("invalid_value", rref, "host %q is not a valid name", r.Host)
			continue
		}
		if strings.HasPrefix(host, "*.") {
			c.warn("wildcard_egress_host", rref, "%s matches every subdomain; whoever can create one gets a channel", host)
		}
		for _, suffix := range sharedHostSuffixes {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				c.warn("shared_tenant_host", rref, "%s serves content of many customers; without the application intermediary this is a general exfiltration channel", host)
			}
		}
		if providerAPIHosts[host] && len(r.Paths) == 0 {
			c.warn("general_provider_api", rref, "general access to %s is much wider than one named template to a confirmed recipient; restrict methods and paths or use a broker operation", host)
		}
	}
}

// cross performs checks that need the whole set.
func (c *compiler) cross() {
	s := c.set
	for _, o := range s.Operations {
		ref := KindOperationPolicy + "/" + o.Metadata.Name
		if d := s.FirstDeny(DenyQuery{Principals: []string{o.Spec.Principal}, Workload: o.Spec.Workload, Operation: o.Spec.Operation, Resource: o.Spec.Resource}); d != nil {
			c.warn("shadowed_by_mandatory_deny", ref, "never takes effect: mandatory deny %s (%s)", d.Metadata.Name, d.Spec.Reason)
		}
		// A direct credential for the same resource next to a brokered
		// operation means the broker is not the only way in.
		if w, ok := s.Workloads[o.Spec.Workload]; ok {
			for _, h := range w.Spec.Holds {
				if h.Via == "direct" && resourceType(h.Resource) == o.Spec.Resource {
					c.warn("parallel_direct_access", ref, "workload %s also holds %s directly; the brokered limit can be bypassed", o.Spec.Workload, h.Resource)
				}
			}
		}
	}
	for _, a := range s.Access {
		ref := KindAccessPolicy + "/" + a.Metadata.Name
		if d := s.FirstDeny(DenyQuery{Principals: a.Spec.Principals, Service: a.Spec.Service, Operation: "connect"}); d != nil {
			c.warn("shadowed_by_mandatory_deny", ref, "restricted by mandatory deny %s (%s)", d.Metadata.Name, d.Spec.Reason)
		}
	}
	for _, name := range s.WorkloadNames() {
		if _, ok := s.Egress[name]; !ok {
			c.warn("no_egress_policy", KindWorkload+"/"+name, "no EgressPolicy: every new outbound connection is refused")
		} else if s.Workloads[name].PrivateNetwork() && len(s.Egress[name].Spec.Allow) > 0 {
			c.err("private_network_no_ports", KindEgressPolicy+"/"+s.Egress[name].Metadata.Name, "workload %s has a private network and reaches no destination", name)
		}
	}
	for _, name := range s.ServiceNames() {
		svc := s.Services[name]
		if svc.Spec.Exposure == "private" && len(s.AccessFor(name)) == 0 {
			c.warn("unreachable_service", KindService+"/"+name, "no AccessPolicy: nobody can reach this service")
		}
	}
}

// resourceType strips a scheme and instance from a holding resource so it can
// be compared with an operation resource: "db:shop/orders" -> "orders".
func resourceType(r string) string {
	if i := strings.LastIndexAny(r, "/:"); i >= 0 {
		r = r[i+1:]
	}
	return strings.TrimSuffix(r, "s")
}
