package extauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/decision"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/gateway"
)

const host = "shop.workshop.example"

func newServer(t *testing.T) *Server {
	t.Helper()
	fixed, err := enforce.NewFixed("workshop", "production", examples.Workshop("target"), budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Gateway: &gateway.Gateway{Source: fixed, DecideOnly: true, Scheme: "https",
		Auth: authn.Static{"tok-c77": {Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}}}}}
}

func check(t *testing.T, s *Server, method, path, body string, headers map[string]string) *authv3.CheckResponse {
	t.Helper()
	h := map[string]string{":method": method, ":path": path, ":authority": host}
	for k, v := range headers {
		h[strings.ToLower(k)] = v
	}
	resp, err := s.Check(context.Background(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Source:  &authv3.AttributeContext_Peer{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: "203.0.113.9", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 51234}}}}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Method: method, Path: path, Host: host, Headers: h, Body: body}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func okHeaders(r *authv3.CheckResponse) (map[string]string, []string) {
	out := map[string]string{}
	ok := r.GetOkResponse()
	if ok == nil {
		return nil, nil
	}
	for _, h := range ok.GetHeaders() {
		out[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return out, ok.GetHeadersToRemove()
}

func TestChecksDecideLikeTheGateway(t *testing.T) {
	s := newServer(t)
	r := check(t, s, "GET", "/products", "", map[string]string{"Stit-Subject": "admin", "X-Forwarded-For": "10.9.9.9"})
	h, remove := okHeaders(r)
	if h == nil || h["stit-route"] != "product-list" || h["stit-tenant"] != "workshop" {
		t.Fatalf("allowed: %v", r)
	}
	// The forwarded address is the client Envoy saw, not the one it claimed.
	if h["x-forwarded-for"] != "203.0.113.9" {
		t.Fatalf("x-forwarded-for: %q", h["x-forwarded-for"])
	}
	if strings.Join(remove, ",") != "stit-subject" {
		t.Fatalf("headers to remove: %v", remove)
	}
	if h, _ := okHeaders(check(t, s, "GET", "/orders/o-1001", "", map[string]string{"Authorization": "Bearer tok-c77"})); h["stit-subject"] != "c-77" {
		t.Fatalf("customer: %v", h)
	}
	for _, c := range []struct {
		method, path, body string
		hdr                map[string]string
		status             int
		code               string
	}{
		{"GET", "/admin", "", nil, 404, "route_not_allowed"},
		{"GET", "/products/%2e%2e/admin", "", nil, 400, ""},
		{"POST", "/cart/items", `{"sku":"A","qty":1}`, map[string]string{"Content-Type": "application/json"}, 401, "authentication_required"},
		{"POST", "/cart/items", `{"sku":"A","qty":1,"admin":true}`, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer tok-c77"}, 422, ""},
	} {
		r := check(t, s, c.method, c.path, c.body, c.hdr)
		d := r.GetDeniedResponse()
		if d == nil || int(d.GetStatus().GetCode()) != c.status || (c.code != "" && !strings.Contains(d.GetBody(), `"code":"`+c.code+`"`)) {
			t.Errorf("%s %s: %v, want %d %s", c.method, c.path, r, c.status, c.code)
		}
	}
	if h, _ := okHeaders(check(t, s, "POST", "/cart/items", `{"sku":"MF-1","qty":2}`, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer tok-c77"})); h == nil {
		t.Fatal("a valid body was refused")
	}
}

const envoyConfig = `static_resources:
  listeners:
  - name: main
    address: {socket_address: {address: 127.0.0.1, port_value: %[1]d}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: ingress
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes:
              - match: {prefix: "/"}
                route: {cluster: app}
          http_filters:
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              transport_api_version: V3
              failure_mode_allow: false
              with_request_body: {max_request_bytes: 65536, allow_partial_message: false}
              grpc_service:
                envoy_grpc: {cluster_name: stit}
                timeout: 2s
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: app
    type: STATIC
    connect_timeout: 1s
    load_assignment:
      cluster_name: app
      endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %[3]d}}}}]}]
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
  address: {socket_address: {address: 127.0.0.1, port_value: %[4]d}}
`

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// The same checks through a real Envoy speaking gRPC to the service.
func TestEnvoyOverGRPC(t *testing.T) {
	image := os.Getenv("STIT_ENVOY_IMAGE")
	if image == "" {
		t.Skip("set STIT_ENVOY_IMAGE (and have Docker) to run Envoy")
	}
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := map[string]string{}
		for k := range r.Header {
			hdr[strings.ToLower(k)] = r.Header.Get(k)
		}
		body, _ := io.ReadAll(r.Body)
		json.NewEncoder(w).Encode(map[string]any{"headers": hdr, "body": string(body)})
	}))
	appLn, _ := net.Listen("tcp", "127.0.0.1:0")
	app.Listener = appLn
	app.Start()
	defer app.Close()

	grpcLn, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := grpc.NewServer()
	authv3.RegisterAuthorizationServer(srv, newServer(t))
	go srv.Serve(grpcLn)
	defer srv.Stop()

	envoyPort, adminPort := freePort(t), freePort(t)
	dir := t.TempDir()
	cfg := fmt.Sprintf(envoyConfig, envoyPort, grpcLn.Addr().(*net.TCPAddr).Port, appLn.Addr().(*net.TCPAddr).Port, adminPort)
	os.WriteFile(filepath.Join(dir, "envoy.yaml"), []byte(cfg), 0o644)
	name := fmt.Sprintf("stit-envoy-grpc-%d", os.Getpid())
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
	for i := 0; i < 120; i++ {
		if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ready", adminPort)); err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	do := func(method, path, body string, hdr ...string) (int, map[string]any) {
		req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", envoyPort, path), bytes.NewReader([]byte(body)))
		req.Host = host
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got map[string]any
		raw, _ := io.ReadAll(resp.Body)
		json.Unmarshal(raw, &got)
		return resp.StatusCode, got
	}
	status, got := do("GET", "/products", "", "Stit-Subject", "admin")
	h, _ := got["headers"].(map[string]any)
	if status != 200 || h["stit-route"] != "product-list" || h["stit-subject"] != nil {
		t.Fatalf("allowed: %d %v", status, got)
	}
	if status, got := do("GET", "/orders/o-1001", "", "Authorization", "Bearer tok-c77"); status != 200 || got["headers"].(map[string]any)["stit-subject"] != "c-77" {
		t.Fatalf("customer: %d %v", status, got)
	}
	if status, got := do("GET", "/admin", ""); status != 404 || got["error"].(map[string]any)["code"] != "route_not_allowed" {
		t.Fatalf("refused: %d %v", status, got)
	}
	if status, _ := do("POST", "/cart/items", `{"sku":"A","qty":1,"admin":true}`, "Content-Type", "application/json", "Authorization", "Bearer tok-c77"); status != 422 {
		t.Fatalf("schema: %d", status)
	}
	if status, got := do("POST", "/cart/items", `{"sku":"MF-1","qty":2}`, "Content-Type", "application/json", "Authorization", "Bearer tok-c77"); status != 200 || got["body"] != `{"sku":"MF-1","qty":2}` {
		t.Fatalf("valid body: %d %v", status, got)
	}
}

func decisionRequest(method, path string) decision.RouteRequest {
	return decision.RouteRequest{Host: host, Method: method, Path: path, Client: "ip:203.0.113.9"}
}
