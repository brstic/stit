package compile

import (
	"errors"
	"strings"
	"testing"

	"github.com/brstic/stit/examples"
)

const testHead = `
---
apiVersion: stit/v1
kind: PolicyTest
metadata: {tenant: workshop, environment: production, name: more}
spec:
  cases:
`

func tested(cases string) (*Result, error) {
	return Tested("workshop", "production", []byte(string(examples.Workshop("target"))+testHead+cases))
}

func TestPolicyTestsDecide(t *testing.T) {
	src := examples.Workshop("target")
	res, err := Tested("workshop", "production", src)
	if err != nil || Cases(res.Set) < 10 {
		t.Fatalf("the example's own tests: %v %v", err, res.Issues)
	}
	// Somebody removes the prohibition a test is about.
	weaker := strings.Replace(string(src), `principals: ["group:contractors"]`, `principals: ["group:visitors"]`, 1)
	if weaker == string(src) {
		t.Fatal("the example changed")
	}
	res, err = Tested("workshop", "production", []byte(weaker))
	if !errors.Is(err, ErrInvalid) || len(res.Issues) == 0 {
		t.Fatalf("a weakened policy: %v", err)
	}
	last := res.Issues[len(res.Issues)-1]
	if last.Code != "test_failed" || last.Ref != "PolicyTest/private-access" || !strings.Contains(last.Message, "expected deny (mandatory_deny), the policy says allow by dba-orders-db") {
		t.Fatalf("issue: %+v", last)
	}
	// An enforcement point that already has it goes on using it.
	if _, err := Source("workshop", "production", []byte(weaker)); err != nil {
		t.Fatal(err)
	}
}

func TestEveryKindOfCase(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"access":               {`{as: {subject: x, groups: [dba]}, access: {service: nowhere}, expect: allow}`, "expected allow, the policy says deny (no_matching_policy)"},
		"operation, no object": {`{as: {subject: c, roles: [customer], workload: shop-web}, operation: {workload: shop-web, operation: license.issue, resource: {type: purchase, missing: true, owner: c}}, expect: allow}`, "expected allow"},
		"approval":             {`{as: {subject: s, roles: [support], workload: orders-api}, operation: {workload: orders-api, operation: order.refund, amount: 600000, resource: {type: order, attrs: {paid: true, recipient_confirmed: true}}}, expect: allow}`, "the policy says approval by refund-order"},
		"route":                {`{route: {host: shop.workshop.example, method: POST, path: /products}, expect: allow}`, "expected allow"},
		"route of a rival":     {`{as: {subject: r, tenant: rival, roles: [customer]}, route: {host: shop.workshop.example, method: GET, path: /orders/1}, expect: allow}`, "expected allow"},
		"egress":               {`{egress: {workload: shop-web, host: api.payments.example, ip: 8.8.8.8, port: 443, method: POST, path: /v1/charges}, expect: deny}`, "expected deny, the policy says allow by shop-web-egress"},
		"another reason":       {`{route: {host: shop.workshop.example, method: GET, path: /orders/1}, expect: deny, reason: budget_exhausted}`, "expected deny (budget_exhausted)"},
	} {
		res, err := tested("    - " + strings.Replace(c.body, "{", "{name: the case, ", 1) + "\n")
		if !errors.Is(err, ErrInvalid) || len(res.Issues) == 0 {
			t.Errorf("%s: passed", name)
			continue
		}
		if m := res.Issues[len(res.Issues)-1]; m.Code != "test_failed" || !strings.Contains(m.Message, c.want) {
			t.Errorf("%s: %+v", name, m)
		}
	}
}

func TestCaseForm(t *testing.T) {
	for name, body := range map[string]string{
		"nothing asked":       `{name: a, expect: deny}`,
		"two questions":       `{name: a, access: {service: x}, route: {host: h, method: GET, path: /}, expect: deny}`,
		"no name":             `{access: {service: x}, expect: deny}`,
		"unknown expectation": `{name: a, access: {service: x}, expect: maybe}`,
		"approval of a page":  `{name: a, route: {host: h, method: GET, path: /}, expect: approval}`,
		"a reason to allow":   `{name: a, access: {service: x}, expect: allow, reason: ok}`,
		"no subject":          `{name: a, as: {groups: [dba]}, access: {service: x}, expect: deny}`,
		"odd risk":            `{name: a, as: {subject: x, risk: some}, access: {service: x}, expect: deny}`,
		"a caller for egress": `{name: a, as: {subject: x}, egress: {workload: shop-web, service: x}, expect: deny}`,
		"unknown field":       `{name: a, acess: {service: x}, expect: deny}`,
	} {
		res, err := tested("    - " + body + "\n")
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, i := range res.Issues {
			if i.Code == "test_failed" {
				t.Errorf("%s: the malformed case was run: %+v", name, i)
			}
		}
	}
}
