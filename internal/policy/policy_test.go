package policy

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func loadDir(t *testing.T, dir string) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "examples", "workshop", dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no example files in %s: %v", dir, err)
	}
	sort.Strings(files)
	var all []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, []byte("\n---\n")...)
		all = append(all, b...)
	}
	return all
}

func codes(issues []Issue, severity string) map[string]int {
	m := map[string]int{}
	for _, i := range issues {
		if i.Severity == severity {
			m[i.Code]++
		}
	}
	return m
}

func TestTargetExampleCompilesClean(t *testing.T) {
	d, issues := Parse(loadDir(t, "target"))
	if HasErrors(issues) {
		t.Fatalf("parse: %v", issues)
	}
	set, issues := Compile("workshop", "production", d)
	for _, i := range issues {
		if i.Severity == SeverityError {
			t.Errorf("unexpected error: %s", i)
		}
	}
	if len(set.Services) != 5 || len(set.Workloads) != 3 || len(set.Operations) != 10 || len(set.Access) != 4 || len(set.Egress) != 3 || len(set.Denies) != 2 || len(set.Routes) != 1 {
		t.Fatalf("set sizes: %d services %d workloads %d ops %d access %d egress %d denies %d routes",
			len(set.Services), len(set.Workloads), len(set.Operations), len(set.Access), len(set.Egress), len(set.Denies), len(set.Routes))
	}
	if w := codes(issues, SeverityWarning); len(w) != 0 {
		t.Errorf("the target example should be warning free, got %v", w)
	}
	// The example from the specification survives a round trip untouched.
	var spec *OperationPolicy
	for _, o := range set.Operations {
		if o.Metadata.Name == "read-own-order" {
			spec = o
		}
	}
	if spec == nil || spec.Metadata.Revision != 42 || spec.Spec.Grant.TTLSeconds != 20 || spec.Spec.Result.MaxRows != 1 ||
		strings.Join(spec.Spec.Result.Fields, ",") != "order_id,status,total,currency" || spec.Spec.Budgets.TenantPerMinute != 3000 {
		t.Fatalf("spec example changed: %+v", spec)
	}
}

func TestBeforeExampleIsFlagged(t *testing.T) {
	d, issues := Parse(loadDir(t, "before"))
	if HasErrors(issues) {
		t.Fatalf("parse: %v", issues)
	}
	_, issues = Compile("workshop", "production", d)
	if HasErrors(issues) {
		t.Fatalf("the before state must compile so it can be analysed: %v", issues)
	}
	w := codes(issues, SeverityWarning)
	for _, want := range []string{"direct_secret_holding", "no_device_check", "general_provider_api", "wildcard_egress_host", "shared_tenant_host", "no_egress_policy", "unreachable_service"} {
		if w[want] == 0 {
			t.Errorf("expected warning %s, got %v", want, w)
		}
	}
}

const base = `
apiVersion: stit/v1
kind: Workload
metadata: {tenant: t, environment: production, name: app}
spec:
  owner: team
  site: dc
  runtime: python
  imageDigest: sha256:aa11bb22cc33dd44ee55ff660718293a4b5c6d7e8f90a1b2c3d4e5f60718293a
  profile: isolated
  sandbox:
    readOnly: [/usr, /srv/app/code]
    readWrite: [/srv/app/data]
    execute: [/usr/bin/python3]
    limits: {memoryMiB: 128, maxProcesses: 8}
---
apiVersion: stit/v1
kind: Service
metadata: {tenant: t, environment: production, name: db}
spec: {owner: team, site: dc, protocol: postgres, destination: "10.0.0.5:5432", exposure: private, classification: restricted, critical: true}
---
apiVersion: stit/v1
kind: AccessPolicy
metadata: {tenant: t, environment: production, name: dba}
spec: {service: db, principals: ["group:dba"], requireDevice: true, maxSessionSeconds: 600, onDependencyFailure: deny}
---
apiVersion: stit/v1
kind: EgressPolicy
metadata: {tenant: t, environment: production, name: app-egress}
spec: {workload: app, allow: [{service: db}]}
`

const goodOp = `
---
apiVersion: stit/v1
kind: OperationPolicy
metadata: {tenant: t, environment: production, name: op}
spec:
  workload: app
  principal: authenticated-customer
  operation: order.read
  resource: order
  checks: [tenant_matches_verified_identity, owner_matches_verified_subject]
  grant: {audience: orders-broker, ttlSeconds: 20, maxUses: 1, bindToClientKey: true}
  result: {maxRows: 1, fields: [order_id]}
  budgets: {principalPerMinute: 30, tenantPerMinute: 3000}
  onDependencyFailure: deny
`

func compileSrc(t *testing.T, src string) []Issue {
	t.Helper()
	d, issues := Parse([]byte(src))
	if HasErrors(issues) {
		return issues
	}
	_, issues = Compile("t", "production", d)
	return issues
}

func TestBaseIsValid(t *testing.T) {
	if issues := compileSrc(t, base+goodOp); HasErrors(issues) {
		t.Fatalf("baseline invalid: %v", issues)
	}
}

// Every forbidden privilege and structural mistake is rejected at publication
// with a stable code.
func TestRejections(t *testing.T) {
	cases := []struct {
		name, code string
		src        string
	}{
		{"unknown field", "schema", strings.Replace(base, "owner: team\n  site: dc\n  runtime", "owner: team\n  surprise: 1\n  site: dc\n  runtime", 1)},
		{"unknown kind", "unknown_kind", base + "\n---\napiVersion: stit/v1\nkind: Backdoor\nmetadata: {tenant: t, environment: production, name: x}\nspec: {}\n"},
		{"wrong version", "unsupported_version", strings.Replace(base, "apiVersion: stit/v1\nkind: Service", "apiVersion: stit/v2\nkind: Service", 1)},
		{"yaml alias", "alias_not_allowed", "apiVersion: stit/v1\nkind: MandatoryDeny\nmetadata: &m {tenant: t, environment: production, name: a}\nspec: {operations: [x.y], reason: r}\n"},
		{"duplicate key", "schema", "apiVersion: stit/v1\nkind: MandatoryDeny\nmetadata: {tenant: t, environment: production, name: a}\nspec: {reason: a, reason: b, operations: [x.y]}\n"},
		{"duplicate document", "duplicate", base + strings.Replace(base, "\napiVersion: stit/v1\nkind: Workload", "\n---\napiVersion: stit/v1\nkind: Workload", 1)},
		{"other tenant", "scope_mismatch", strings.Replace(base, "name: db}", "name: db2}\nspec: {owner: team, site: dc, protocol: tcp, destination: \"10.0.0.6:1\", exposure: private, classification: internal}\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: other, environment: production, name: db}", 1)},
		{"test identity in production", "scope_mismatch", strings.Replace(base, "metadata: {tenant: t, environment: production, name: dba}", "metadata: {tenant: t, environment: test, name: dba}", 1)},
		{"metadata destination", "forbidden_destination", strings.Replace(base, "10.0.0.5:5432", "169.254.169.254:80", 1)},
		{"multicast destination", "forbidden_destination", strings.Replace(strings.Replace(base, "10.0.0.5:5432", "239.1.2.3:5000", 1), "protocol: postgres", "protocol: udp", 1)},
		{"a workload that would connect over UDP", "udp_egress", strings.Replace(base, "protocol: postgres", "protocol: udp", 1)},
		{"a public service over UDP", "invalid_value", base + "\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: t, environment: production, name: voice}\nspec: {owner: team, site: dc, protocol: udp, destination: \"10.0.0.6:5060\", exposure: public, classification: internal}\n"},
		{"modbus without a rule", "invalid_value", base + "\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: t, environment: production, name: plc}\nspec: {owner: team, site: dc, protocol: modbus, destination: \"10.0.0.6:502\", exposure: private, classification: internal}\n"},
		{"every unit at once", "invalid_value", base + "\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: t, environment: production, name: plc}\nspec: {owner: team, site: dc, protocol: modbus, destination: \"10.0.0.6:502\", exposure: private, classification: internal, modbus: {units: [0], read: [{table: coils, from: 0, count: 8}], maxRequestsPerSecond: 5}}\n"},
		{"a table that does not exist", "invalid_value", base + "\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: t, environment: production, name: plc}\nspec: {owner: team, site: dc, protocol: modbus, destination: \"10.0.0.6:502\", exposure: private, classification: internal, modbus: {units: [1], read: [{table: files, from: 0, count: 8}], maxRequestsPerSecond: 5}}\n"},
		{"past the end of a table", "invalid_value", base + "\n---\napiVersion: stit/v1\nkind: Service\nmetadata: {tenant: t, environment: production, name: plc}\nspec: {owner: team, site: dc, protocol: modbus, destination: \"10.0.0.6:502\", exposure: private, classification: internal, modbus: {units: [1], read: [{table: coils, from: 65535, count: 2}], maxRequestsPerSecond: 5}}\n"},
		{"destination without port", "invalid_value", strings.Replace(base, "10.0.0.5:5432", "10.0.0.5", 1)},
		{"docker socket", "forbidden_host_access", strings.Replace(base, "readWrite: [/srv/app/data]", "readWrite: [/srv/app/data, /var/run/docker.sock]", 1)},
		{"root directory", "forbidden_host_access", strings.Replace(base, "readOnly: [/usr, /srv/app/code]", "readOnly: [/]", 1)},
		{"stit control dir", "forbidden_host_access", strings.Replace(base, "readOnly: [/usr, /srv/app/code]", "readOnly: [/usr, /run/stit/control.sock]", 1)},
		{"writable code", "forbidden_writable_code", strings.Replace(base, "readWrite: [/srv/app/data]", "readWrite: [/srv/app]", 1)},
		{"writable interpreter", "forbidden_writable_code", strings.Replace(base, "readWrite: [/srv/app/data]", "readWrite: [/usr/bin]", 1)},
		{"path traversal", "invalid_value", strings.Replace(base, "readWrite: [/srv/app/data]", "readWrite: [/srv/app/data/../../etc]", 1)},
		{"no limits", "missing_limits", strings.Replace(base, "limits: {memoryMiB: 128, maxProcesses: 8}", "limits: {memoryMiB: 0, maxProcesses: 0}", 1)},
		{"run as root", "forbidden_root", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    user: {uid: 0, gid: 0}\n    readOnly", 1)},
		{"ports in a virtual machine", "microvm_no_network", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    require: [no_new_privs, microvm]\n    connectTcpPorts: [443]\n    readOnly", 1)},
		{"ports in a private network", "private_network_no_ports", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    require: [no_new_privs, private_network]\n    bindTcpPorts: [443]\n    readOnly", 1)},
		{"destinations out of a private network", "private_network_no_ports", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    require: [no_new_privs, private_network]\n    readOnly", 1)},
		{"a required limit without a number", "missing_limits", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    require: [no_new_privs, log_limit]\n    readOnly", 1)},
		{"executable memory both ways", "invalid_value", strings.Replace(base, "sandbox:\n    readOnly", "sandbox:\n    require: [no_new_privs, no_exec_memory]\n    allowJit: true\n    readOnly", 1)},
		{"disk limit without an account", "missing_field", strings.Replace(base, "limits: {memoryMiB: 128, maxProcesses: 8}", "limits: {memoryMiB: 128, maxProcesses: 8, diskMiB: 64}", 1)},
		{"floating image tag", "invalid_value", strings.Replace(base, "sha256:aa11bb22cc33dd44ee55ff660718293a4b5c6d7e8f90a1b2c3d4e5f60718293a", "latest", 1)},
		{"wildcard principal", "forbidden_wildcard_principal", strings.Replace(base, `principals: ["group:dba"]`, `principals: ["any-authenticated"]`, 1)},
		{"critical without device", "critical_requires_device", strings.Replace(base, "requireDevice: true, ", "", 1)},
		{"critical long session", "critical_session_too_long", strings.Replace(base, "maxSessionSeconds: 600", "maxSessionSeconds: 7200", 1)},
		{"fail open access", "forbidden_fail_open", strings.Replace(base, "onDependencyFailure: deny}", "onDependencyFailure: allow}", 1)},
		{"access to unknown service", "unknown_reference", strings.Replace(base, "{service: db, principals", "{service: nope, principals", 1)},
		{"egress to metadata", "forbidden_egress_destination", strings.Replace(base, "allow: [{service: db}]", "allow: [{host: 169.254.169.254, ports: [80]}]", 1)},
		{"egress to mapped loopback", "forbidden_egress_destination", strings.Replace(base, "allow: [{service: db}]", `allow: [{host: "::ffff:127.0.0.1", ports: [80]}]`, 1)},
		{"egress to raw internal ip", "forbidden_egress_destination", strings.Replace(base, "allow: [{service: db}]", "allow: [{host: 10.0.0.9, ports: [5432]}]", 1)},
		{"egress metadata name", "forbidden_egress_destination", strings.Replace(base, "allow: [{service: db}]", "allow: [{host: metadata.google.internal, ports: [80]}]", 1)},
		{"egress both service and host", "invalid_value", strings.Replace(base, "allow: [{service: db}]", "allow: [{service: db, host: a.example.com, ports: [443]}]", 1)},
		{"generic sql operation", "forbidden_generic_operation", base + strings.Replace(goodOp, "operation: order.read", "operation: sql.query", 1)},
		{"raw signing operation", "forbidden_generic_operation", base + strings.Replace(goodOp, "operation: order.read", "operation: bytes.raw", 1)},
		{"wildcard resource", "forbidden_generic_operation", base + strings.Replace(goodOp, "resource: order", `resource: "*"`, 1)},
		{"cross tenant", "forbidden_cross_tenant", base + strings.Replace(goodOp, "checks: [tenant_matches_verified_identity, owner_matches_verified_subject]", "checks: [owner_matches_verified_subject]", 1)},
		{"unknown check", "unknown_check", base + strings.Replace(goodOp, "owner_matches_verified_subject]", "is_admin]", 1)},
		{"bearer grant", "forbidden_bearer_grant", base + strings.Replace(goodOp, "bindToClientKey: true", "bindToClientKey: false", 1)},
		{"long lived grant", "invalid_value", base + strings.Replace(goodOp, "ttlSeconds: 20", "ttlSeconds: 86400", 1)},
		{"fail open operation", "forbidden_fail_open", base + strings.Replace(goodOp, "onDependencyFailure: deny", "onDependencyFailure: allow", 1)},
		{"no budget", "missing_budget", base + strings.Replace(goodOp, "budgets: {principalPerMinute: 30, tenantPerMinute: 3000}", "budgets: {principalPerMinute: 0, tenantPerMinute: 0}", 1)},
		{"unbounded read", "unbounded_result", base + strings.Replace(goodOp, "result: {maxRows: 1, fields: [order_id]}", "result: {}", 1)},
		{"deferral without an intent", "invalid_value", base + strings.Replace(goodOp, "onDependencyFailure: deny", "deferSeconds: 60\n  onDependencyFailure: deny", 1)},
		{"deferral without an end", "invalid_value", base + strings.Replace(goodOp, "onDependencyFailure: deny", "binding: true\n  deferSeconds: 86400\n  onDependencyFailure: deny", 1)},
		{"binding multi use", "binding_single_use", base + strings.Replace(strings.Replace(goodOp, "maxUses: 1", "maxUses: 3", 1), "onDependencyFailure: deny", "binding: true\n  onDependencyFailure: deny", 1)},
		{"conflicting operations", "conflict", base + goodOp + strings.Replace(goodOp, "name: op}", "name: op2}", 1)},
		{"operation for unknown workload", "unknown_reference", base + strings.Replace(goodOp, "workload: app", "workload: ghost", 1)},
		{"deny without selector", "deny_matches_everything", base + "\n---\napiVersion: stit/v1\nkind: MandatoryDeny\nmetadata: {tenant: t, environment: production, name: all}\nspec: {reason: nope}\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			issues := compileSrc(t, c.src)
			if codes(issues, SeverityError)[c.code] == 0 {
				t.Fatalf("want error %s, got %v", c.code, issues)
			}
		})
	}
}

func TestRouteValidation(t *testing.T) {
	route := func(body string) string {
		return base + `
---
apiVersion: stit/v1
kind: RoutePolicy
metadata: {tenant: t, environment: production, name: web}
spec:
  workload: app
  hosts: [shop.example.com]
  limits: {maxHeaderBytes: 8192, maxBodyBytes: 65536, headerTimeoutMillis: 5000}
  budgets: {clientPerMinute: 60, servicePerMinute: 6000}
  routes:
` + body
	}
	if issues := compileSrc(t, route("    - {id: home, methods: [GET], path: /, auth: anonymous}\n")); HasErrors(issues) {
		t.Fatalf("valid route rejected: %v", issues)
	}
	for name, c := range map[string]struct{ body, code string }{
		"dot segments":                 {"    - {id: a, methods: [GET], path: /a/../b, auth: anonymous}\n", "invalid_value"},
		"encoded path":                 {"    - {id: a, methods: [GET], path: /a%2fb, auth: anonymous}\n", "invalid_value"},
		"double slash":                 {"    - {id: a, methods: [GET], path: //a, auth: anonymous}\n", "invalid_value"},
		"unknown method":               {"    - {id: a, methods: [TRACE], path: /a, auth: anonymous}\n", "invalid_value"},
		"unknown contract mode":        {"    - {id: a, methods: [GET], path: /a, auth: anonymous, contract: log, response: {type: object, properties: {}}}\n", "invalid_value"},
		"reporting against nothing":    {"    - {id: a, methods: [GET], path: /a, auth: anonymous, contract: report}\n", "missing_field"},
		"reporting on a sensitive one": {"    - {id: a, methods: [GET], path: /a, auth: authenticated, sensitive: true, contract: report, response: {type: object, properties: {}}}\n", "contract_not_enforced"},
		"anonymous sensitive":          {"    - {id: a, methods: [GET], path: /a, auth: anonymous, sensitive: true}\n", "forbidden_anonymous_sensitive"},
		"duplicate route":              {"    - {id: a, methods: [GET], path: /a, auth: anonymous}\n    - {id: b, methods: [GET], path: /a, auth: authenticated}\n", "conflict"},
		"unbounded schema":             {"    - {id: a, methods: [POST], path: /a, auth: authenticated, request: {type: string}}\n", "invalid_schema"},
		"template in exact":            {"    - {id: a, methods: [GET], path: \"/a/{id}\", auth: anonymous}\n", "invalid_value"},
		"websocket no limits":          {"    - {id: a, methods: [GET], path: /ws, auth: authenticated, websocket: {maxSeconds: 0, maxMessages: 0, maxMessageBytes: 0}}\n", "missing_limits"},
	} {
		if codes(compileSrc(t, route(c.body)), SeverityError)[c.code] == 0 {
			t.Errorf("%s: want %s, got %v", name, c.code, compileSrc(t, route(c.body)))
		}
	}
	w := codes(compileSrc(t, route("    - {id: a, methods: [POST], path: /legacy, auth: authenticated}\n")), SeverityWarning)
	if w["route_without_schema"] == 0 {
		t.Errorf("legacy body route should warn, got %v", w)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "anything", true}, {"license.*", "license.issue", true}, {"license.*", "licenses", false},
		{"*.export", "report.export", true}, {"a*c*e", "abcde", true}, {"a*c*e", "abde", false},
		{"exact", "exact", true}, {"exact", "exactly", false}, {"a*", "a", true}, {"*a", "ba", true}, {"a*a", "a", false},
	} {
		if Glob(c.p, c.s) != c.want {
			t.Errorf("Glob(%q,%q) != %v", c.p, c.s, c.want)
		}
	}
}

func TestMandatoryDenyMatching(t *testing.T) {
	d := &MandatoryDeny{Spec: MandatoryDenySpec{Principals: []string{"group:contractors"}, Services: []string{"orders-db", "license-*"}}}
	if !d.Matches(DenyQuery{Principals: []string{"user:x", "group:contractors"}, Service: "license-broker"}) {
		t.Error("should match")
	}
	if d.Matches(DenyQuery{Principals: []string{"group:dba"}, Service: "orders-db"}) {
		t.Error("other principal matched")
	}
	if d.Matches(DenyQuery{Principals: []string{"group:contractors"}, Service: "admin-ssh"}) {
		t.Error("other service matched")
	}
	if d.Matches(DenyQuery{Principals: []string{"group:contractors"}, Operation: "order.read"}) {
		t.Error("a deny scoped to services must not match a query without a service")
	}
}
