package extauthz

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/gateway"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/revocation"
)

// switching is a policy source whose active policy can be replaced.
type switching struct {
	cur atomic.Pointer[enforce.Active]
}

func (s *switching) Current() *enforce.Active  { return s.cur.Load() }
func (s *switching) Revoked() *revocation.List { return revocation.NewList() }
func (s *switching) LeaseValid() bool          { return true }
func (s *switching) set(t *testing.T, src []byte) {
	t.Helper()
	f, err := enforce.NewFixed("workshop", "production", src, budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	s.cur.Store(f.Current())
}

func serve(t *testing.T, srv *grpc.Server) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	return ln.Addr().(*net.TCPAddr).Port
}

// envoyMatch picks the route Envoy would: the first whose path and method
// match (regular expressions match the whole value).
func envoyMatch(t *testing.T, vh *routev3.VirtualHost, method, path string) *routev3.Route {
	t.Helper()
	full := func(re, v string) bool { return regexp.MustCompile(`^(?:` + re + `)$`).MatchString(v) }
	for _, r := range vh.GetRoutes() {
		m := r.GetMatch()
		ok := false
		switch p := m.GetPathSpecifier().(type) {
		case *routev3.RouteMatch_Path:
			ok = p.Path == path
		case *routev3.RouteMatch_Prefix:
			ok = strings.HasPrefix(path, p.Prefix)
		case *routev3.RouteMatch_SafeRegex:
			ok = full(p.SafeRegex.GetRegex(), path)
		default:
			t.Fatalf("unexpected matcher %T", p)
		}
		for _, h := range m.GetHeaders() {
			ok = ok && h.GetName() == ":method" && full(h.GetStringMatch().GetSafeRegex().GetRegex(), method)
		}
		if ok {
			return r
		}
	}
	return nil
}

// The route table Envoy gets names, for every request, the route the
// decision engine names - and nothing where the engine finds none.
func TestRenderedRoutesAgreeWithTheEngine(t *testing.T) {
	src := &switching{}
	src.set(t, examples.Workshop("target"))
	x := &XDS{Source: src, Config: config.XDS{Node: "edge-1", Listen: "0.0.0.0:8443", Cluster: "stit"},
		Backends: map[string]config.Backend{"shop-web": {URL: "http://127.0.0.1:8000"}}}
	res, err := x.Render(src.Current().Set)
	if err != nil {
		t.Fatal(err)
	}
	rc := res[resource.RouteType][0].(*routev3.RouteConfiguration)
	if last := rc.VirtualHosts[len(rc.VirtualHosts)-1]; last.Domains[0] != "*" || last.Routes[0].GetDirectResponse().GetStatus() != 404 {
		t.Fatalf("an unknown host is not refused: %v", last)
	}
	vh := rc.VirtualHosts[0]
	s := newServer(t)
	found := 0
	for _, method := range []string{"GET", "HEAD", "POST", "DELETE", "PUT"} {
		for _, path := range []string{"/", "/products", "/products/", "/products/LD-1", "/products/LD-1/x", "/productsx", "/static", "/static/", "/static/a/b.js", "/staticfoo",
			"/search", "/cart/items", "/orders/o-1001", "/orders", "/checkout", "/purchases/p-1/license", "/webhooks/payment", "/account/avatar", "/admin", "/ws"} {
			r := envoyMatch(t, vh, method, path)
			if r == nil {
				t.Fatalf("%s %s matches no route at all", method, path)
			}
			d := s.Gateway.Source.Current().Engine.AuthorizeRoute(context.Background(), decisionRequest(method, path))
			want := ""
			if d.Route != nil {
				want = d.Route.ID
				found++
			}
			if r.GetName() != want {
				t.Errorf("%s %s: envoy takes %q, the engine %q", method, path, r.GetName(), want)
			}
			if want == "" && r.GetDirectResponse().GetStatus() != 404 {
				t.Errorf("%s %s would be forwarded", method, path)
			}
		}
	}
	if found < 10 {
		t.Fatalf("only %d requests matched a route: the comparison says little", found)
	}
}

func TestDiscoveryAnswersOnlyTheConfiguredNode(t *testing.T) {
	src := &switching{}
	x := &XDS{Source: src, Config: config.XDS{Node: "edge-1", Listen: "0.0.0.0:8443", Cluster: "stit"}}
	srv := grpc.NewServer()
	x.Register(t.Context(), srv)
	port := serve(t, srv)
	cc, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", port), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ask := func(node *corev3.Node, wait time.Duration) (*discoveryv3.DiscoveryResponse, error) {
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		st, err := discoveryv3.NewAggregatedDiscoveryServiceClient(cc).StreamAggregatedResources(ctx)
		if err != nil {
			return nil, err
		}
		if err := st.Send(&discoveryv3.DiscoveryRequest{Node: node, TypeUrl: resource.ListenerType}); err != nil {
			return nil, err
		}
		return st.Recv()
	}
	// No verified policy: nothing to serve, so Envoy opens no listener.
	if r, err := ask(&corev3.Node{Id: "edge-1"}, 500*time.Millisecond); err == nil {
		t.Fatalf("configuration without a policy: %v", r)
	}
	src.set(t, examples.Workshop("target"))
	if err := x.Update(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r, err := ask(&corev3.Node{Id: "edge-1"}, 5*time.Second); err != nil || len(r.GetResources()) != 1 {
		t.Fatalf("configured node: %v %v", r, err)
	}
	for _, n := range []*corev3.Node{{Id: "edge-2"}, {}, nil} {
		if r, err := ask(n, 5*time.Second); err == nil {
			t.Fatalf("node %v was answered: %v", n, r)
		}
	}
}

func TestHTTPSBackendsArePinned(t *testing.T) {
	src := &switching{}
	src.set(t, examples.Workshop("target"))
	x := &XDS{Source: src, TrustDomain: "stit.test", Config: config.XDS{Node: "edge-1", Listen: "0.0.0.0:8443", Cluster: "stit"},
		Backends: map[string]config.Backend{"shop-web": {URL: "https://shop:8443", MTLS: true}}}
	if _, err := x.Render(src.Current().Set); err == nil {
		t.Fatal("an mtls backend was rendered without certificates to verify it")
	}
	x.Config.Upstream = config.TLSFiles{Cert: "/c", Key: "/k", CA: "/ca"}
	res, err := x.Render(src.Current().Set)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(res[resource.ClusterType][0]); !strings.Contains(got, "transport_sockets.tls") {
		t.Fatalf("no TLS towards the backend: %s", got)
	}
}

const adsBootstrap = `node: {id: %[1]s, cluster: edge}
dynamic_resources:
  ads_config:
    api_type: GRPC
    transport_api_version: V3
    grpc_services: [{envoy_grpc: {cluster_name: stit}}]
  lds_config: {resource_api_version: V3, ads: {}}
  cds_config: {resource_api_version: V3, ads: {}}
static_resources:
  clusters:
  - name: stit
    type: STATIC
    connect_timeout: 1s
    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config: {http2_protocol_options: {}}
    load_assignment:
      cluster_name: stit
      endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %[2]d}}}}]}]
admin:
  address: {socket_address: {address: 127.0.0.1, port_value: %[3]d}}
`

// A real Envoy that knows only where STIT is: listener, certificate, routes
// and clusters all come from the policy, over TLS to clients and mutual TLS
// to the application, and a new policy changes them without a restart.
func TestEnvoyConfiguredByXDS(t *testing.T) {
	image := os.Getenv("STIT_ENVOY_IMAGE")
	if image == "" {
		t.Skip("set STIT_ENVOY_IMAGE (and have Docker) to run Envoy")
	}
	ca, err := identity.NewCA("stit.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	write := func(name string, id identity.ID) config.TLSFiles {
		leaf, err := ca.Issue(id, time.Hour, host)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := leaf.WriteFiles(filepath.Join(dir, name), "tls", ca.CertPEM()); err != nil {
			t.Fatal(err)
		}
		// Envoy runs as another user in the container.
		filepath.Walk(filepath.Join(dir, name), func(p string, fi os.FileInfo, _ error) error {
			if fi.IsDir() {
				return os.Chmod(p, 0o755)
			}
			return os.Chmod(p, 0o644)
		})
		return config.TLSFiles{Cert: "/cfg/" + name + "/tls.crt", Key: "/cfg/" + name + "/tls.key", CA: "/cfg/" + name + "/ca.crt"}
	}
	gwID := identity.Gateway("stit.test", "workshop", "production", "gw-1")
	public, upstream := write("public", gwID), write("upstream", gwID)

	appLeaf, err := ca.Issue(identity.Workload("stit.test", "workshop", "production", "shop-web"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer, _ := identity.PeerID(*r.TLS, "stit.test")
		json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "route": r.Header.Get("Stit-Route"), "subject": r.Header.Get("Stit-Subject"), "peer": peer.String()})
	}))
	app.TLS = identity.ServerTLS(appLeaf.TLS, ca.Pool(), true)
	app.StartTLS()
	defer app.Close()

	src := &switching{}
	src.set(t, examples.Workshop("target"))
	envoyPort, adminPort := freePort(t), freePort(t)
	x := &XDS{Source: src, TrustDomain: "stit.test",
		Config:   config.XDS{Node: "edge-1", Listen: fmt.Sprintf("127.0.0.1:%d", envoyPort), Cluster: "stit", TLS: public, Upstream: upstream},
		Backends: map[string]config.Backend{"shop-web": {URL: "https://" + app.Listener.Addr().String(), MTLS: true}}}
	gw := &gateway.Gateway{Source: src, DecideOnly: true, Scheme: "https", Auth: authn.Static{"tok-c77": {Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}}}}
	srv := grpc.NewServer()
	authv3.RegisterAuthorizationServer(srv, &Server{Gateway: gw})
	x.Register(t.Context(), srv)
	port := serve(t, srv)
	go x.Run(t.Context())

	os.WriteFile(filepath.Join(dir, "envoy.yaml"), []byte(fmt.Sprintf(adsBootstrap, "edge-1", port, adminPort)), 0o644)
	name := fmt.Sprintf("stit-envoy-xds-%d", os.Getpid())
	if out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", "host", "-v", dir+":/cfg:ro", image, "-c", "/cfg/envoy.yaml", "--log-level", "warn").CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("envoy log:\n%s", logs)
		}
		exec.Command("docker", "rm", "-f", name).Run()
	})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.CertPEM())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: host}}}
	do := func(method, path, body string, hdr ...string) (int, map[string]any, error) {
		req, _ := http.NewRequest(method, fmt.Sprintf("https://127.0.0.1:%d%s", envoyPort, path), bytes.NewReader([]byte(body)))
		req.Host = host
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var got map[string]any
		json.Unmarshal(raw, &got)
		return resp.StatusCode, got, nil
	}
	var status int
	var got map[string]any
	for i := 0; i < 120; i++ {
		if status, got, err = do("GET", "/products", ""); err == nil && status == 200 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if status != 200 || got["route"] != "product-list" || got["peer"] != gwID.String() {
		t.Fatalf("first request: %d %v %v", status, got, err)
	}
	if status, got, _ := do("GET", "/orders/o-1001", "", "Authorization", "Bearer tok-c77", "Stit-Subject", "admin"); status != 200 || got["subject"] != "c-77" {
		t.Fatalf("customer: %d %v", status, got)
	}
	for _, c := range []struct {
		method, path string
		status       int
	}{{"GET", "/admin", 404}, {"GET", "/orders/o-1001", 401}, {"DELETE", "/products", 405}, {"GET", "/products%2Fx", 400}} {
		if status, got, err := do(c.method, c.path, ""); status != c.status {
			t.Errorf("%s %s: %d %v %v, want %d", c.method, c.path, status, got, err, c.status)
		}
	}
	// A new policy without /search takes the route away while Envoy runs.
	if status, _, _ := do("GET", "/search", ""); status != 200 {
		t.Fatalf("/search before: %d", status)
	}
	before := x.version()
	next := regexp.MustCompile(`(?m)^ *- \{id: search,.*\n`).ReplaceAll(examples.Workshop("target"), nil)
	src.set(t, next)
	deadline := time.Now().Add(15 * time.Second)
	for routed := true; routed; {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/config_dump?resource=dynamic_route_configs", adminPort))
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			routed = !strings.Contains(string(raw), "stit_routes") || strings.Contains(string(raw), `"/search"`)
		}
		if routed && time.Now().After(deadline) {
			t.Fatal("envoy kept the withdrawn route")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if x.version() == before {
		t.Fatal("no new version was published")
	}
	if status, _, _ := do("GET", "/search", ""); status != 404 {
		t.Fatalf("/search after: %d", status)
	}
	if status, _, _ := do("GET", "/products", ""); status != 200 {
		t.Fatalf("/products after the update: %d", status)
	}
}
