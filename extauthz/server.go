// Package extauthz serves STIT's gateway decisions as Envoy's gRPC external
// authorization service (envoy.service.auth.v3.Authorization).
//
// Each CheckRequest becomes the HTTP request it describes and goes through
// the gateway in decision mode - the same pipeline as when the gateway
// proxies itself: route, identity, schema, limits, budgets, webhook
// signature. An allowed request is answered OK with the headers the
// application is to receive and the client-supplied ones Envoy must remove;
// a refused one with the gateway's status and error body.
//
// It is a separate Go module so that Envoy's and gRPC's libraries stay out
// of the main module.
package extauthz

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"

	"github.com/brstic/stit/internal/gateway"
)

// Server implements envoy.service.auth.v3.Authorization over a gateway
// that runs in decision mode.
type Server struct {
	authv3.UnimplementedAuthorizationServer
	Gateway *gateway.Gateway
}

// The headers of a refusal that reach the client.
var clientHeaders = map[string]bool{"content-type": true, "www-authenticate": true, "retry-after": true, "stit-request-id": true, "cache-control": true}

// Check implements the Authorization service.
func (s *Server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	attrs := req.GetAttributes().GetRequest().GetHttp()
	if attrs == nil {
		return deny(http.StatusBadRequest, []byte(`{"error":{"code":"check_malformed","status":400}}`), nil), nil
	}
	body := attrs.GetRawBody()
	if len(body) == 0 && attrs.GetBody() != "" {
		body = []byte(attrs.GetBody())
	}
	target := attrs.GetPath()
	if target == "" {
		target = "/"
	}
	r, err := http.NewRequestWithContext(ctx, attrs.GetMethod(), "http://stit.invalid"+target, bytes.NewReader(body))
	if err != nil {
		return deny(http.StatusBadRequest, []byte(`{"error":{"code":"path_malformed","status":400}}`), nil), nil
	}
	r.RequestURI = target
	r.Host = attrs.GetHost()
	r.ContentLength = int64(len(body))
	for k, v := range attrs.GetHeaders() {
		if strings.HasPrefix(k, ":") {
			continue // pseudo-headers: method, path and authority are above
		}
		if strings.EqualFold(k, "content-length") {
			continue
		}
		r.Header.Add(k, v)
	}
	// The client as Envoy saw it: budgets per client and the forwarded
	// address come from here, never from a header the client sent.
	if sa := req.GetAttributes().GetSource().GetAddress().GetSocketAddress(); sa != nil {
		r.RemoteAddr = net.JoinHostPort(sa.GetAddress(), strconv.Itoa(int(sa.GetPortValue())))
	} else {
		r.RemoteAddr = "0.0.0.0:0"
	}
	rec := httptest.NewRecorder()
	s.Gateway.ServeHTTP(rec, r)
	res := rec.Result()
	if res.StatusCode != http.StatusOK {
		return deny(res.StatusCode, rec.Body.Bytes(), res.Header), nil
	}
	ok := &authv3.OkHttpResponse{}
	for name, values := range res.Header {
		lower := strings.ToLower(name)
		switch lower {
		case "x-envoy-auth-headers-to-remove":
			for _, h := range strings.Split(values[0], ",") {
				if h = strings.TrimSpace(h); h != "" {
					ok.HeadersToRemove = append(ok.HeadersToRemove, h)
				}
			}
			continue
		case "content-type", "content-length":
			continue
		}
		for _, v := range values {
			ok.Headers = append(ok.Headers, &corev3.HeaderValueOption{
				Header:       &corev3.HeaderValue{Key: lower, Value: v},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			})
		}
	}
	return &authv3.CheckResponse{Status: &status.Status{Code: int32(codes.OK)}, HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: ok}}, nil
}

func deny(code int, body []byte, h http.Header) *authv3.CheckResponse {
	d := &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode(code)}, Body: string(body)}
	for name, values := range h {
		if clientHeaders[strings.ToLower(name)] {
			for _, v := range values {
				d.Headers = append(d.Headers, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: strings.ToLower(name), Value: v}})
			}
		}
	}
	return &authv3.CheckResponse{Status: &status.Status{Code: int32(codes.PermissionDenied)}, HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: d}}
}
