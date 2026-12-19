// Package envoy runs the gateway as the ext_authz service of a real Envoy.
//
// It needs Docker and pulls an Envoy image, so it runs only when
// STIT_ENVOY_IMAGE names one (CI: envoyproxy/envoy:v1.33-latest).
package envoy

import (
	"bytes"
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

	"github.com/brstic/stit/examples"
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/budget"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/gateway"
)

const host = "shop.workshop.example"

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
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
              http_service:
                server_uri: {uri: "http://127.0.0.1:%[2]d", cluster: stit, timeout: 2s}
                authorization_request:
                  allowed_headers:
                    patterns: [{safe_regex: {regex: ".*"}}]
                authorization_response:
                  allowed_upstream_headers:
                    patterns:
                    - {prefix: "stit-", ignore_case: true}
                    - {prefix: "x-forwarded-", ignore_case: true}
                    - {exact: "traceparent", ignore_case: true}
                  allowed_client_headers:
                    patterns:
                    - {exact: "stit-reason", ignore_case: true}
                    - {exact: "stit-request-id", ignore_case: true}
                    - {exact: "www-authenticate", ignore_case: true}
                    - {exact: "retry-after", ignore_case: true}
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
    load_assignment:
      cluster_name: stit
      endpoints: [{lb_endpoints: [{endpoint: {address: {socket_address: {address: 127.0.0.1, port_value: %[2]d}}}}]}]
admin:
  address: {socket_address: {address: 127.0.0.1, port_value: %[4]d}}
`

func TestEnvoyWithTheGatewayAsExtAuthz(t *testing.T) {
	image := os.Getenv("STIT_ENVOY_IMAGE")
	if image == "" {
		t.Skip("set STIT_ENVOY_IMAGE (and have Docker) to run Envoy")
	}
	// The application: echoes what it was given.
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := map[string]string{}
		for k := range r.Header {
			hdr[strings.ToLower(k)] = r.Header.Get(k)
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"path": r.URL.Path, "headers": hdr, "body": string(body)})
	}))
	appLn, _ := net.Listen("tcp", "127.0.0.1:0")
	app.Listener = appLn
	app.Start()
	defer app.Close()

	fixed, err := enforce.NewFixed("workshop", "production", examples.Workshop("target"), budget.NewMemory(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	gw := &gateway.Gateway{Source: fixed, DecideOnly: true, Scheme: "https",
		Auth: authn.Static{"tok-c77": {Tenant: "workshop", Subject: "c-77", Roles: []string{"customer"}}}}
	gwLn, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &http.Server{Handler: gw, ConnContext: gateway.ConnContext, ReadHeaderTimeout: 2 * time.Second}
	go srv.Serve(&gateway.Listener{Listener: gwLn, MaxHeaderBytes: 16384, MaxConns: 64})
	defer srv.Close()

	envoyPort, adminPort := freePort(t), freePort(t)
	dir := t.TempDir()
	cfg := fmt.Sprintf(envoyConfig, envoyPort, gwLn.Addr().(*net.TCPAddr).Port, appLn.Addr().(*net.TCPAddr).Port, adminPort)
	if err := os.WriteFile(filepath.Join(dir, "envoy.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("stit-envoy-%d", os.Getpid())
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--network", "host",
		"-v", dir+":/cfg:ro", image, "-c", "/cfg/envoy.yaml", "--log-level", "warn").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("envoy log:\n%s", logs)
		}
		exec.Command("docker", "rm", "-f", name).Run()
	})
	ready := false
	for i := 0; i < 120 && !ready; i++ {
		if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ready", adminPort)); err == nil {
			ready = resp.StatusCode == 200
			resp.Body.Close()
		}
		if !ready {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !ready {
		t.Fatal("envoy did not become ready")
	}

	client := &http.Client{Timeout: 5 * time.Second}
	do := func(method, path, body string, hdr ...string) (int, map[string]any, http.Header) {
		t.Helper()
		req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", envoyPort, path), bytes.NewReader([]byte(body)))
		req.Host = host
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got map[string]any
		raw, _ := io.ReadAll(resp.Body)
		json.Unmarshal(raw, &got)
		return resp.StatusCode, got, resp.Header
	}
	headersOf := func(m map[string]any) map[string]any {
		h, _ := m["headers"].(map[string]any)
		return h
	}

	// Allowed: Envoy forwards, the application gets the gateway's headers
	// and none of the forged ones.
	status, got, _ := do("GET", "/products", "", "Stit-Subject", "admin", "Stit-Tenant", "rival")
	h := headersOf(got)
	if status != 200 || h["stit-route"] != "product-list" || h["stit-tenant"] != "workshop" {
		t.Fatalf("allowed request: %d %v", status, got)
	}
	if _, forged := h["stit-subject"]; forged {
		t.Fatalf("a forged subject reached the application: %v", h)
	}
	// A verified customer.
	if status, got, _ := do("GET", "/orders/o-1001", "", "Authorization", "Bearer tok-c77"); status != 200 || headersOf(got)["stit-subject"] != "c-77" {
		t.Fatalf("customer: %d %v", status, got)
	}
	// Refusals come back from the gateway with its reason; nothing is
	// forwarded.
	for _, c := range []struct {
		method, path, body string
		hdr                []string
		status             int
		reason             string
	}{
		{"GET", "/admin", "", nil, 404, "route_not_allowed"},
		{"POST", "/cart/items", `{"sku":"A","qty":1}`, []string{"Content-Type", "application/json"}, 401, "authentication_required"},
		{"POST", "/cart/items", `{"sku":"A","qty":1,"admin":true}`, []string{"Content-Type", "application/json", "Authorization", "Bearer tok-c77"}, 422, ""},
	} {
		status, got, _ := do(c.method, c.path, c.body, c.hdr...)
		code := ""
		if e, ok := got["error"].(map[string]any); ok {
			code, _ = e["code"].(string)
		}
		if status != c.status || (c.reason != "" && code != c.reason) {
			t.Errorf("%s %s: %d %q %v, want %d %q", c.method, c.path, status, code, got, c.status, c.reason)
		}
		if _, forwarded := got["path"]; forwarded {
			t.Errorf("%s %s reached the application", c.method, c.path)
		}
	}
	// A valid body passes with the body Envoy sent along.
	if status, got, _ := do("POST", "/cart/items", `{"sku":"MF-1","qty":2}`, "Content-Type", "application/json", "Authorization", "Bearer tok-c77"); status != 200 || got["body"] != `{"sku":"MF-1","qty":2}` {
		t.Fatalf("valid body: %d %v", status, got)
	}
}
