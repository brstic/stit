package signer

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/bundle"
	"github.com/brstic/stit/internal/compile"
	"github.com/brstic/stit/internal/keys"
	"github.com/brstic/stit/internal/revocation"
)

var now = time.Unix(1797500000, 0)

type fixture struct {
	s        *Signer
	control  *keys.Key
	reviewer *keys.Key
	res      *compile.Result
	source   string
}

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{control: keys.FromSeed(keys.Bundle, 1), reviewer: keys.FromSeed("device", 3), source: string(examples.Workshop("target"))}
	res, err := compile.Source("workshop", "production", []byte(f.source))
	if err != nil {
		t.Fatal(err)
	}
	f.res = res
	f.s = &Signer{
		Key:          keys.FromSeed(keys.Cosign, 2),
		Control:      map[string]ed25519.PublicKey{f.control.ID: f.control.Public()},
		Approvers:    map[string][]ed25519.PublicKey{"vera": {f.reviewer.Public()}},
		MinApprovals: 1, StatePath: filepath.Join(t.TempDir(), "state.json"),
		Clock: func() time.Time { return now },
	}
	return f
}

type opt func(*bundle.Manifest, *compile.Content)

func (f *fixture) request(t *testing.T, revision int64, target string, signWith *keys.Key, opts ...opt) Request {
	t.Helper()
	content := f.res.For(target, compile.PolicyRef{Number: 7, Hash: f.res.Hash})
	m := bundle.Manifest{Tenant: "workshop", Environment: "production", Revision: revision, Target: target,
		CreatedAt: now.Unix(), NotBefore: now.Unix(), NotAfter: now.Add(15 * time.Minute).Unix()}
	for _, o := range opts {
		o(&m, &content)
	}
	m.Content, _ = json.Marshal(content)
	env, err := bundle.Seal(m)
	if err != nil {
		t.Fatal(err)
	}
	if signWith != nil {
		env.Sign(signWith.ID, signWith.Private)
	}
	return Request{Envelope: env.Marshal(), Source: f.source, Author: "olga",
		Approvals: []Approval{{Approver: "vera", Signature: SignApproval("workshop", "production", f.res.Hash, f.reviewer.Private)}}}
}

func TestCosignAcceptsWhatWasApproved(t *testing.T) {
	f := setup(t)
	for i, target := range []string{"site:belgrade-dc", compile.TargetEdge} {
		env, err := f.s.Cosign(context.Background(), f.request(t, int64(10+i), target, f.control))
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if len(env.Signatures) != 2 {
			t.Fatalf("signatures: %d", len(env.Signatures))
		}
		root := bundle.TrustRoot{Keys: map[string]ed25519.PublicKey{f.control.ID: f.control.Public(), f.s.Key.ID: f.s.Key.Public()}, Threshold: 2}
		v := &bundle.Verifier{Root: root, Tenant: "workshop", Environment: "production", Targets: []string{target}, AgentVersion: "1.0.0", Clock: func() time.Time { return now }}
		if _, err := v.Verify(env, bundle.State{}); err != nil {
			t.Fatalf("an agent rejects the cosigned bundle: %v", err)
		}
	}
}

// Everything a compromised control plane could try.
func TestCosignRefusals(t *testing.T) {
	cases := []struct {
		name string
		code string
		make func(f *fixture, t *testing.T) Request
	}{
		{"not signed by the release key", CodeNotReleased, func(f *fixture, t *testing.T) Request { return f.request(t, 10, "site:belgrade-dc", nil) }},
		{"signed by somebody else", CodeNotReleased, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", keys.FromSeed(keys.Bundle, 9))
		}},
		{"a destination the policy does not declare", CodeContent, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", f.control, func(_ *bundle.Manifest, c *compile.Content) {
				c.Services = append(c.Services, compile.Service{Name: "backdoor", Site: "belgrade-dc", Protocol: "tcp", Destination: "10.0.9.9:22"})
			})
		}},
		{"a redirected destination", CodeContent, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", f.control, func(_ *bundle.Manifest, c *compile.Content) { c.Services[0].Destination = "203.0.113.7:5432" })
		}},
		{"a weakened sandbox", CodeContent, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", f.control, func(_ *bundle.Manifest, c *compile.Content) { c.Workloads[0].Sandbox.Require = nil })
		}},
		{"source that was not approved", CodeContent, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, compile.TargetEdge, f.control)
			r.Source = strings.Replace(r.Source, "ttlSeconds: 20", "ttlSeconds: 25", 1)
			return r
		}},
		{"source with errors", CodeSource, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Source = "kind: Nope"
			return r
		}},
		{"no approval", CodeApprovals, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Approvals = nil
			return r
		}},
		{"approval of another hash", CodeApprovals, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Approvals[0].Signature = SignApproval("workshop", "production", "sha256:other", f.reviewer.Private)
			return r
		}},
		{"approval for another environment", CodeApprovals, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Approvals[0].Signature = SignApproval("workshop", "staging", f.res.Hash, f.reviewer.Private)
			return r
		}},
		{"the author approves their own change", CodeApprovals, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Author = "vera"
			return r
		}},
		{"approval signed with an unknown key", CodeApprovals, func(f *fixture, t *testing.T) Request {
			r := f.request(t, 10, "site:belgrade-dc", f.control)
			r.Approvals[0].Signature = SignApproval("workshop", "production", f.res.Hash, keys.FromSeed("device", 8).Private)
			return r
		}},
		{"a bundle valid for a week", CodeWindow, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", f.control, func(m *bundle.Manifest, _ *compile.Content) { m.NotAfter = now.Add(7 * 24 * time.Hour).Unix() })
		}},
		{"a bundle that is already over", CodeWindow, func(f *fixture, t *testing.T) Request {
			return f.request(t, 10, "site:belgrade-dc", f.control, func(m *bundle.Manifest, _ *compile.Content) {
				m.NotBefore, m.NotAfter = now.Add(-time.Hour).Unix(), now.Add(-time.Minute).Unix()
			})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := setup(t)
			if _, err := f.s.Cosign(context.Background(), c.make(f, t)); CodeOf(err) != c.code {
				t.Fatalf("got %v, want %s", err, c.code)
			}
		})
	}
}

func TestCosignIsMonotonicAcrossRestarts(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	revoked := func(m *bundle.Manifest, _ *compile.Content) {
		m.Revocations = revocation.Set{Epoch: 4, Sessions: []string{"s-stolen"}, Subjects: map[string]int64{"workshop/mallory": 100}}
	}
	if _, err := f.s.Cosign(ctx, f.request(t, 10, "site:belgrade-dc", f.control, revoked)); err != nil {
		t.Fatal(err)
	}
	// The signer restarts; its memory is on disk.
	restarted := &Signer{Key: f.s.Key, Control: f.s.Control, Approvers: f.s.Approvers, MinApprovals: 1, StatePath: f.s.StatePath, Clock: f.s.Clock}
	f.s = restarted
	if _, err := f.s.Cosign(ctx, f.request(t, 10, "site:belgrade-dc", f.control, revoked)); CodeOf(err) != CodeRevision {
		t.Fatalf("same revision signed twice: %v", err)
	}
	if _, err := f.s.Cosign(ctx, f.request(t, 9, "site:belgrade-dc", f.control, revoked)); CodeOf(err) != CodeRevision {
		t.Fatalf("older revision signed: %v", err)
	}
	// A "rollback" that forgets the revocation is refused in every variant.
	for name, o := range map[string]opt{
		"no revocations": func(m *bundle.Manifest, _ *compile.Content) {},
		"lower epoch": func(m *bundle.Manifest, _ *compile.Content) {
			m.Revocations = revocation.Set{Epoch: 3, Sessions: []string{"s-stolen"}}
		},
		"session dropped": func(m *bundle.Manifest, _ *compile.Content) {
			m.Revocations = revocation.Set{Epoch: 5, Subjects: map[string]int64{"workshop/mallory": 100}}
		},
		"cut-off moved back": func(m *bundle.Manifest, _ *compile.Content) {
			m.Revocations = revocation.Set{Epoch: 5, Sessions: []string{"s-stolen"}, Subjects: map[string]int64{"workshop/mallory": 50}}
		},
	} {
		if _, err := f.s.Cosign(ctx, f.request(t, 11, "site:belgrade-dc", f.control, o)); CodeOf(err) != CodeRevocations {
			t.Errorf("%s: %v", name, err)
		}
	}
	more := func(m *bundle.Manifest, _ *compile.Content) {
		m.Revocations = revocation.Set{Epoch: 5, Sessions: []string{"s-other", "s-stolen"}, Subjects: map[string]int64{"workshop/mallory": 100}}
	}
	if _, err := f.s.Cosign(ctx, f.request(t, 11, "site:belgrade-dc", f.control, more)); err != nil {
		t.Fatalf("growing revocations refused: %v", err)
	}
	// Other targets have their own sequence.
	if _, err := f.s.Cosign(ctx, f.request(t, 3, compile.TargetEdge, f.control, more)); err != nil {
		t.Fatalf("independent target: %v", err)
	}
}

func TestCosignOverHTTP(t *testing.T) {
	f := setup(t)
	srv := httptest.NewServer(f.s.Handler())
	defer srv.Close()
	c := &Client{URL: srv.URL}
	env, err := c.Cosign(context.Background(), f.request(t, 10, "site:belgrade-dc", f.control))
	if err != nil || len(env.Signatures) != 2 {
		t.Fatalf("%v", err)
	}
	r := f.request(t, 11, "site:belgrade-dc", f.control)
	r.Approvals = nil
	if _, err := c.Cosign(context.Background(), r); CodeOf(err) != CodeApprovals {
		t.Fatalf("refusal code lost over HTTP: %v", err)
	}
}

// A control plane that skips the tests does not get them past the signer.
func TestCosignRunsThePolicysTests(t *testing.T) {
	f := setup(t)
	use := func(source string) {
		t.Helper()
		res, err := compile.Source("workshop", "production", []byte(source))
		if err != nil {
			t.Fatal(err)
		}
		f.source, f.res = source, res
	}
	cosign := func() error {
		_, err := f.s.Cosign(context.Background(), f.request(t, 10, compile.TargetEdge, f.control))
		return err
	}
	use(strings.Replace(f.source, `principals: ["group:contractors"]`, `principals: ["group:visitors"]`, 1))
	if err := cosign(); err == nil || !strings.Contains(err.Error(), "test_failed") {
		t.Fatalf("signed with a failing test: %v", err)
	}
	// Without the tests it is a policy like any other, unless they are required.
	i := strings.Index(f.source, "# What the documents above must decide.")
	if i < 0 {
		t.Fatal("the example changed")
	}
	use(f.source[:i])
	f.s.RequireTests = true
	if err := cosign(); err == nil || !strings.Contains(err.Error(), "requires them") {
		t.Fatalf("signed without tests: %v", err)
	}
	f.s.RequireTests = false
	if err := cosign(); err != nil {
		t.Fatal(err)
	}
}
