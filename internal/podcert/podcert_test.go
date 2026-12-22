package podcert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brstic/stit/internal/audit"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
)

// cluster is an API server with one pod and one request at a time.
type cluster struct {
	t   *testing.T
	mu  sync.Mutex
	pod Pod
	req Request
}

func (c *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer the-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	const requests = "/apis/certificates.k8s.io/v1/namespaces/shop/podcertificaterequests"
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/v1/namespaces/shop/pods/web-1":
		json.NewEncoder(w).Encode(c.pod)
	case r.Method == "GET" && r.URL.Path == requests && r.URL.Query().Get("watch") == "":
		json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]string{"resourceVersion": "7"}, "items": []Request{c.req}})
	case r.Method == "GET" && r.URL.Path == requests:
		json.NewEncoder(w).Encode(map[string]any{"type": "MODIFIED", "object": c.req})
	case r.Method == "PATCH" && r.URL.Path == requests+"/r-1/status":
		var body struct {
			Metadata meta   `json:"metadata"`
			Status   Status `json:"status"`
		}
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &body); err != nil || body.Metadata.ResourceVersion != c.req.Metadata.ResourceVersion {
			w.WriteHeader(http.StatusConflict)
			return
		}
		c.req.Status = body.Status
		json.NewEncoder(w).Encode(c.req)
	default:
		c.t.Errorf("unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

func setup(t *testing.T) (*Signer, *cluster, *enforce.Fixed, *time.Time) {
	t.Helper()
	files, _ := filepath.Glob("../../examples/workshop/target/*.yaml")
	var src []byte
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src = append(append(src, "\n---\n"...), raw...)
	}
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	fixed, err := enforce.NewFixed("workshop", "production", src, budget.NewMemory(), clock)
	if err != nil {
		t.Fatal(err)
	}
	c := &cluster{t: t}
	srv := httptest.NewTLSServer(c)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	os.WriteFile(dir+"/ca", ca, 0o600)
	os.WriteFile(dir+"/token", []byte("the-token\n"), 0o600)
	api, err := NewAPI(srv.URL, dir+"/ca", dir+"/token")
	if err != nil {
		t.Fatal(err)
	}
	wca, err := identity.NewWorkloadCA("stit.test", "workshop", "production", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := &Signer{API: api, CA: wca, Source: fixed, Clock: clock, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		TrustDomain: "stit.test", Tenant: "workshop", Environment: "production", Lifetime: 2 * time.Hour}
	return s, c, fixed, &now
}

func (c *cluster) ask(t *testing.T, fixed *enforce.Fixed, created time.Time, key crypto.Signer) {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	c.pod, c.req = Pod{}, Request{}
	c.pod.Metadata = meta{Name: "web-1", Namespace: "shop", UID: "u-1", CreationTimestamp: created}
	c.pod.Spec.ServiceAccountName = "shop-web"
	c.pod.Spec.Containers = []container{{Image: "registry.example/shop@" + fixed.Active.Set.Workloads["shop-web"].Spec.ImageDigest}}
	c.req.Metadata = meta{Name: "r-1", Namespace: "shop", UID: "q-1", ResourceVersion: "3"}
	c.req.Spec.SignerName, c.req.Spec.PodName, c.req.Spec.PodUID, c.req.Spec.ServiceAccountName = SignerName, "web-1", "u-1", "shop-web"
	c.req.Spec.StubPKCS10Request, c.req.Spec.MaxExpirationSeconds = csr, 86400
}

func ecKey(curve elliptic.Curve) crypto.Signer {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func TestAPodGetsTheCertificateOfItsWorkload(t *testing.T) {
	s, c, fixed, now := setup(t)
	var events []audit.Event
	s.Events = func(e audit.Event) { events = append(events, e) }
	key := ecKey(elliptic.P256())
	c.ask(t, fixed, now.Add(-time.Hour), key)
	c.req.Spec.MaxExpirationSeconds = 3600
	if err := s.handle(context.Background(), &c.req); err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(c.req.Status.CertificateChain))
	if b == nil {
		t.Fatalf("not issued: %+v", c.req.Status)
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := identity.FromCertificate(cert, "stit.test"); err != nil || id != identity.Workload("stit.test", "workshop", "production", "shop-web") {
		t.Errorf("identity %v, %v", id, err)
	}
	if !key.Public().(*ecdsa.PublicKey).Equal(cert.PublicKey) {
		t.Error("the certificate is for another key")
	}
	st := c.req.Status
	if !st.NotBefore.Equal(cert.NotBefore) || !st.NotAfter.Equal(cert.NotAfter) || cert.NotAfter.Sub(cert.NotBefore) != time.Hour || !st.BeginRefreshAt.Before(*st.NotAfter) {
		t.Errorf("times %v %v %v", st.NotBefore, st.BeginRefreshAt, st.NotAfter)
	}
	if len(events) != 1 || events[0].Type != "certificate.issued" {
		t.Errorf("events %+v", events)
	}
	// An answered request stays as it is.
	before := c.req.Status.CertificateChain
	if err := s.handle(context.Background(), &c.req); err != nil || c.req.Status.CertificateChain != before {
		t.Error("answered twice")
	}
}

func TestWhoGetsNoCertificate(t *testing.T) {
	s, c, fixed, now := setup(t)
	old := now.Add(-time.Hour)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	for _, x := range []struct {
		name, want string // a reason, "waits" or "Issued"
		key        crypto.Signer
		change     func()
	}{
		{"Ed25519", "Issued", ed, func() {}},
		{"RSA", "UnsupportedKeyType", rsaKey, func() {}},
		{"annotations", "InvalidUnverifiedUserAnnotations", nil, func() { c.req.Spec.UnverifiedUserAnnotations = map[string]string{"a.example/b": "c"} }},
		{"another account", "AccountMismatch", nil, func() { c.pod.Spec.ServiceAccountName = "billing" }},
		{"not a request", "InvalidRequest", nil, func() { c.req.Spec.StubPKCS10Request = []byte("x") }},
		{"another signer", "waits", nil, func() { c.req.Spec.SignerName = "other.example/x" }},
		{"another pod of that name", "waits", nil, func() { c.pod.Metadata.UID = "u-2" }},
		{"unknown workload", "waits", nil, func() { c.pod.Spec.ServiceAccountName, c.req.Spec.ServiceAccountName = "ghost", "ghost" }},
		{"another image", "waits", nil, func() { c.pod.Spec.Containers[0].Image = "registry.example/shop:latest" }},
		{"a second image", "waits", nil, func() { c.pod.Spec.InitContainers = []container{{Image: "busybox"}} }},
		{"no lease", "waits", nil, func() { fixed.Lease = false }},
	} {
		if x.key == nil {
			x.key = ecKey(elliptic.P256())
		}
		fixed.Lease = true
		c.ask(t, fixed, old, x.key)
		x.change()
		if err := s.handle(context.Background(), &c.req); err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		got := "waits"
		if len(c.req.Status.Conditions) == 1 {
			got = c.req.Status.Conditions[0].Reason
		}
		if got != x.want || (got == "Issued") != (c.req.Status.CertificateChain != "") {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
	}
}

func TestARevokedPodCannotRenew(t *testing.T) {
	s, c, fixed, now := setup(t)
	cut := *now
	fixed.Revoked().Merge(revocation.Set{Epoch: 1, Workloads: map[string]int64{"shop-web": cut.Unix()}})
	ask := func(created time.Time) Status {
		c.ask(t, fixed, created, ecKey(elliptic.P256()))
		if err := s.handle(context.Background(), &c.req); err != nil {
			t.Fatal(err)
		}
		return c.req.Status
	}
	*now = cut.Add(time.Hour)
	for _, created := range []time.Time{cut.Add(-time.Hour), cut} {
		if st := ask(created); len(st.Conditions) != 1 || st.Conditions[0].Reason != "Revoked" {
			t.Errorf("a pod made at %v: %+v", created, st)
		}
	}
	// A new pod starts clean, and right away: its certificate is not dated
	// back into the time that was revoked.
	*now = cut.Add(time.Second)
	st := ask(*now)
	if st.CertificateChain == "" {
		t.Fatalf("a new pod: %+v", st)
	}
	if fixed.Revoked().WorkloadVoid("shop-web", st.NotBefore.Unix()) {
		t.Error("the certificate of the new pod is void from the start")
	}
}

func TestServeAnswersWhatIsThereAndWhatWaits(t *testing.T) {
	s, c, fixed, now := setup(t)
	c.ask(t, fixed, now.Add(-time.Hour), ecKey(elliptic.P384()))
	digest := c.pod.Spec.Containers[0].Image
	c.pod.Spec.Containers[0].Image = "registry.example/shop:latest"
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { s.Serve(ctx, "shop"); close(ended) }()
	until := func(what string, ok func() bool) {
		for end := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			c.mu.Lock()
			done := ok()
			c.mu.Unlock()
			if done {
				return
			}
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	until("not reported", func() bool { return s.Counts()["ImageNotApproved"] == 1 })
	c.mu.Lock()
	c.pod.Spec.Containers[0].Image = digest
	c.mu.Unlock()
	until("not issued", func() bool { return strings.Contains(c.req.Status.CertificateChain, "BEGIN CERTIFICATE") })
	cancel()
	<-ended
	if n := s.Counts(); n["ImageNotApproved"] != 1 || n["issued"] != 1 {
		t.Errorf("counts %v", n)
	}
}
