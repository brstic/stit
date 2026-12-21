package extauthz

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	authzfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	routerv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/router/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	xdsserver "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/brstic/stit/internal/config"
	"github.com/brstic/stit/internal/enforce"
	"github.com/brstic/stit/internal/identity"
	"github.com/brstic/stit/internal/policy"
)

const (
	routeName    = "stit_routes"
	listenerName = "stit_public"
	serverCert   = "stit_server_certificate"
	nodeKey      = "stit"
)

// XDS renders the verified policy as Envoy configuration and serves it over
// the aggregated discovery service (ADS), so that the edge has one source
// of truth: the signed bundle.
//
// Envoy receives a listener on which every request passes ext_authz (no
// answer, no request), one route per declared route and method, and a 404 for
// everything else. The routes are a second layer, not the decision: the
// decision stays with the ext_authz service. Nothing is served before a
// bundle was verified, and a policy that cannot be rendered leaves the last
// good configuration in place.
type XDS struct {
	Source   enforce.Source
	Config   config.XDS
	Backends map[string]config.Backend
	// TrustDomain names the certificates of mTLS backends.
	TrustDomain string
	Log         *slog.Logger

	once  sync.Once
	cache cache.SnapshotCache
	mu    sync.Mutex
	last  string
}

type constantNode struct{}

func (constantNode) ID(*corev3.Node) string { return nodeKey }

func (x *XDS) init() {
	x.once.Do(func() { x.cache = cache.NewSnapshotCache(true, constantNode{}, nil) })
}

// Register adds the discovery service to srv. Only the configured node id
// is answered.
func (x *XDS) Register(ctx context.Context, srv *grpc.Server) {
	x.init()
	var mu sync.Mutex
	known := map[int64]bool{}
	// Envoy names itself in the first request of a stream; a stream that
	// did not start with the configured node gets nothing.
	check := func(id int64, n *corev3.Node) error {
		mu.Lock()
		defer mu.Unlock()
		if n != nil {
			known[id] = n.GetId() == x.Config.Node
		}
		if !known[id] {
			return fmt.Errorf("node %q is not configured", n.GetId())
		}
		return nil
	}
	closed := func(_ context.Context, id int64, _ *corev3.Node) {
		mu.Lock()
		defer mu.Unlock()
		delete(known, id)
	}
	rejected := func(typ, msg string) {
		if msg != "" && x.Log != nil {
			x.Log.Error("envoy rejected its configuration", "type", typ, "error", msg)
		}
	}
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(srv, xdsserver.NewServer(ctx, x.cache, xdsserver.CallbackFuncs{
		StreamRequestFunc: func(_ context.Context, id int64, r *discoveryv3.DiscoveryRequest) error {
			rejected(r.GetTypeUrl(), r.GetErrorDetail().GetMessage())
			return check(id, r.GetNode())
		},
		StreamDeltaRequestFunc: func(_ context.Context, id int64, r *discoveryv3.DeltaDiscoveryRequest) error {
			rejected(r.GetTypeUrl(), r.GetErrorDetail().GetMessage())
			return check(id, r.GetNode())
		},
		StreamClosedFunc:      closed,
		DeltaStreamClosedFunc: closed,
	}))
}

// Run keeps the snapshot equal to the active policy until ctx ends.
func (x *XDS) Run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		if err := x.Update(ctx); err != nil && x.Log != nil {
			x.Log.Error("policy not rendered for envoy; the last configuration stays", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Update renders the active policy once and publishes it if it changed.
func (x *XDS) Update(ctx context.Context) error {
	x.init()
	act := x.Source.Current()
	if act == nil {
		return nil
	}
	res, err := x.Render(act.Set)
	if err != nil {
		return err
	}
	h := sha256.New()
	for _, typ := range []resource.Type{resource.ListenerType, resource.RouteType, resource.ClusterType, resource.SecretType} {
		for _, r := range res[typ] {
			raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "%s %d\n", typ, len(raw))
			h.Write(raw)
		}
	}
	version := hex.EncodeToString(h.Sum(nil))[:16]
	x.mu.Lock()
	defer x.mu.Unlock()
	if version == x.last {
		return nil
	}
	snap, err := cache.NewSnapshot(version, res)
	if err != nil {
		return err
	}
	if err := snap.Consistent(); err != nil {
		return err
	}
	if err := x.cache.SetSnapshot(ctx, nodeKey, snap); err != nil {
		return err
	}
	x.last = version
	if x.Log != nil {
		x.Log.Info("envoy configuration published", "version", version)
	}
	return nil
}

func clusterName(workload string) string { return "app_" + workload }

// Render translates a policy set into Envoy resources.
func (x *XDS) Render(set *policy.Set) (map[resource.Type][]types.Resource, error) {
	headerBytes, bodyBytes := 0, int64(1<<20)
	var headerTimeout time.Duration
	var vhosts []*routev3.VirtualHost
	used := map[string]bool{}
	policies := append([]*policy.RoutePolicy(nil), set.Routes...)
	sort.Slice(policies, func(i, j int) bool { return policies[i].Metadata.Name < policies[j].Metadata.Name })
	for _, rp := range policies {
		l := rp.Spec.Limits
		headerBytes = max(headerBytes, l.MaxHeaderBytes)
		bodyBytes = max(bodyBytes, l.MaxBodyBytes)
		headerTimeout = max(headerTimeout, time.Duration(l.HeaderTimeoutMillis)*time.Millisecond)
		_, served := x.Backends[rp.Spec.Workload]
		if served {
			used[rp.Spec.Workload] = true
		}
		routes := append([]policy.Route(nil), rp.Spec.Routes...)
		// Envoy takes the first match: the engine's order of preference
		// is exact, template, longest prefix.
		sort.SliceStable(routes, func(i, j int) bool { return rank(routes[i]) > rank(routes[j]) })
		vh := &routev3.VirtualHost{Name: rp.Metadata.Name, Domains: rp.Spec.Hosts}
		for i := range routes {
			bodyBytes = max(bodyBytes, routes[i].MaxBodyBytes)
			vh.Routes = append(vh.Routes, renderRoute(&routes[i], rp.Spec.Workload, served))
		}
		vh.Routes = append(vh.Routes, notFound())
		vhosts = append(vhosts, vh)
	}
	vhosts = append(vhosts, &routev3.VirtualHost{Name: "stit_unknown_host", Domains: []string{"*"}, Routes: []*routev3.Route{notFound()}})

	listener, err := x.listener(headerBytes, bodyBytes, headerTimeout)
	if err != nil {
		return nil, err
	}
	out := map[resource.Type][]types.Resource{
		resource.ListenerType: {listener},
		resource.RouteType:    {&routev3.RouteConfiguration{Name: routeName, VirtualHosts: vhosts}},
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c, err := x.cluster(set, n)
		if err != nil {
			return nil, err
		}
		out[resource.ClusterType] = append(out[resource.ClusterType], c)
	}
	if x.Config.TLS.Cert != "" {
		// Delivered as a secret so that Envoy watches the files and picks
		// up a renewed certificate.
		out[resource.SecretType] = []types.Resource{&tlsv3.Secret{Name: serverCert, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
			CertificateChain: file(x.Config.TLS.Cert), PrivateKey: file(x.Config.TLS.Key)}}}}
	}
	return out, nil
}

func rank(r policy.Route) int {
	switch r.Match {
	case "prefix":
		return len(r.Path)
	case "template":
		return 1 << 19
	}
	return 1 << 20
}

func notFound() *routev3.Route {
	return &routev3.Route{Match: &routev3.RouteMatch{PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"}},
		Action: &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: 404}}}
}

func fullMatch(re string) *matcherv3.RegexMatcher { return &matcherv3.RegexMatcher{Regex: re} }

func renderRoute(rt *policy.Route, workload string, served bool) *routev3.Route {
	m := &routev3.RouteMatch{}
	switch rt.Match {
	case "template":
		segs := strings.Split(rt.Path, "/")
		for i, s := range segs {
			if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
				segs[i] = "[^/]+"
			} else {
				segs[i] = regexp.QuoteMeta(s)
			}
		}
		m.PathSpecifier = &routev3.RouteMatch_SafeRegex{SafeRegex: fullMatch(strings.Join(segs, "/"))}
	case "prefix":
		base := strings.TrimSuffix(rt.Path, "/")
		if base == "" {
			m.PathSpecifier = &routev3.RouteMatch_Prefix{Prefix: "/"}
		} else {
			// The path itself, or anything below it; never /staticfoo.
			m.PathSpecifier = &routev3.RouteMatch_SafeRegex{SafeRegex: fullMatch(regexp.QuoteMeta(rt.Path) + "|" + regexp.QuoteMeta(base) + "/.*")}
		}
	default:
		m.PathSpecifier = &routev3.RouteMatch_Path{Path: rt.Path}
	}
	methods := make([]string, len(rt.Methods))
	for i, v := range rt.Methods {
		methods[i] = regexp.QuoteMeta(v)
	}
	m.Headers = []*routev3.HeaderMatcher{{Name: ":method", HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{StringMatch: &matcherv3.StringMatcher{
		MatchPattern: &matcherv3.StringMatcher_SafeRegex{SafeRegex: fullMatch(strings.Join(methods, "|"))}}}}}
	out := &routev3.Route{Name: rt.ID, Match: m}
	if !served {
		out.Action = &routev3.Route_DirectResponse{DirectResponse: &routev3.DirectResponseAction{Status: 503}}
		return out
	}
	act := &routev3.RouteAction{ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: clusterName(workload)}, Timeout: durationpb.New(30 * time.Second)}
	if ws := rt.WebSocket; ws != nil {
		act.UpgradeConfigs = []*routev3.RouteAction_UpgradeConfig{{UpgradeType: "websocket"}}
		act.Timeout = durationpb.New(0)
		if ws.MaxSeconds > 0 {
			act.MaxStreamDuration = &routev3.RouteAction_MaxStreamDuration{MaxStreamDuration: durationpb.New(time.Duration(ws.MaxSeconds) * time.Second)}
		}
	}
	out.Action = &routev3.Route_Route{Route: act}
	return out
}

func file(path string) *corev3.DataSource {
	return &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: path}}
}

func ads() *corev3.ConfigSource {
	return &corev3.ConfigSource{ResourceApiVersion: corev3.ApiVersion_V3, ConfigSourceSpecifier: &corev3.ConfigSource_Ads{Ads: &corev3.AggregatedConfigSource{}}}
}

func address(hostport string) (*corev3.Address, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: host, PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: uint32(n)}}}}, nil
}

func (x *XDS) listener(headerBytes int, bodyBytes int64, headerTimeout time.Duration) (*listenerv3.Listener, error) {
	authz, err := anypb.New(&authzfilterv3.ExtAuthz{
		TransportApiVersion: corev3.ApiVersion_V3,
		FailureModeAllow:    false,
		WithRequestBody:     &authzfilterv3.BufferSettings{MaxRequestBytes: uint32(min(bodyBytes, 64<<20)), PackAsBytes: true},
		Services: &authzfilterv3.ExtAuthz_GrpcService{GrpcService: &corev3.GrpcService{Timeout: durationpb.New(2 * time.Second),
			TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: x.Config.Cluster}}}},
	})
	if err != nil {
		return nil, err
	}
	router, err := anypb.New(&routerv3.Router{})
	if err != nil {
		return nil, err
	}
	hcm := &hcmv3.HttpConnectionManager{
		StatPrefix:     "stit",
		RouteSpecifier: &hcmv3.HttpConnectionManager_Rds{Rds: &hcmv3.Rds{ConfigSource: ads(), RouteConfigName: routeName}},
		HttpFilters: []*hcmv3.HttpFilter{
			{Name: "envoy.filters.http.ext_authz", ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: authz}},
			{Name: "envoy.filters.http.router", ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: router}},
		},
		// One reading of a request: what could be read two ways is refused.
		UseRemoteAddress:             wrapperspb.Bool(true),
		NormalizePath:                wrapperspb.Bool(false),
		PathWithEscapedSlashesAction: hcmv3.HttpConnectionManager_REJECT_REQUEST,
		StripPortMode:                &hcmv3.HttpConnectionManager_StripAnyHostPort{StripAnyHostPort: true},
		CommonHttpProtocolOptions:    &corev3.HttpProtocolOptions{HeadersWithUnderscoresAction: corev3.HttpProtocolOptions_REJECT_REQUEST},
		StreamIdleTimeout:            durationpb.New(5 * time.Minute),
	}
	if headerBytes > 0 {
		hcm.MaxRequestHeadersKb = wrapperspb.UInt32(uint32(min((headerBytes+1023)/1024, 8192)))
	}
	if headerTimeout > 0 {
		hcm.RequestHeadersTimeout = durationpb.New(headerTimeout)
	}
	hcmAny, err := anypb.New(hcm)
	if err != nil {
		return nil, err
	}
	addr, err := address(x.Config.Listen)
	if err != nil {
		return nil, fmt.Errorf("xds.listen: %w", err)
	}
	chain := &listenerv3.FilterChain{Filters: []*listenerv3.Filter{{Name: "envoy.filters.network.http_connection_manager", ConfigType: &listenerv3.Filter_TypedConfig{TypedConfig: hcmAny}}}}
	if x.Config.TLS.Cert != "" {
		chain.TransportSocket, err = tlsSocket(&tlsv3.DownstreamTlsContext{CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsParams:                      &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2},
			AlpnProtocols:                  []string{"h2", "http/1.1"},
			TlsCertificateSdsSecretConfigs: []*tlsv3.SdsSecretConfig{{Name: serverCert, SdsConfig: ads()}},
		}})
		if err != nil {
			return nil, err
		}
	}
	return &listenerv3.Listener{Name: listenerName, Address: addr, FilterChains: []*listenerv3.FilterChain{chain},
		PerConnectionBufferLimitBytes: wrapperspb.UInt32(uint32(min(bodyBytes, 64<<20)))}, nil
}

func tlsSocket(ctx proto.Message) (*corev3.TransportSocket, error) {
	a, err := anypb.New(ctx)
	if err != nil {
		return nil, err
	}
	return &corev3.TransportSocket{Name: "envoy.transport_sockets.tls", ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: a}}, nil
}

func (x *XDS) cluster(set *policy.Set, workload string) (*clusterv3.Cluster, error) {
	be := x.Backends[workload]
	u, err := url.Parse(be.URL)
	if err != nil {
		return nil, err
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("backends.%s: a base path cannot be rendered for envoy", workload)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	addr, err := address(net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, err
	}
	name := clusterName(workload)
	c := &clusterv3.Cluster{
		Name: name, ConnectTimeout: durationpb.New(5 * time.Second),
		ClusterDiscoveryType: &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STRICT_DNS},
		LoadAssignment: &endpointv3.ClusterLoadAssignment{ClusterName: name, Endpoints: []*endpointv3.LocalityLbEndpoints{{
			LbEndpoints: []*endpointv3.LbEndpoint{{HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{Address: addr}}}}}}},
	}
	if u.Scheme != "https" {
		return c, nil
	}
	up := x.Config.Upstream
	if up.CA == "" || (be.MTLS && (up.Cert == "" || up.Key == "")) {
		return nil, errors.New("xds.upstream needs ca (and cert and key for mtls) to reach https backends")
	}
	san := &tlsv3.SubjectAltNameMatcher{SanType: tlsv3.SubjectAltNameMatcher_DNS, Matcher: exact(u.Hostname())}
	common := &tlsv3.CommonTlsContext{TlsParams: &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2, TlsMaximumProtocolVersion: tlsv3.TlsParameters_TLSv1_3}}
	if be.MTLS {
		// The application must hold the workload certificate of this name.
		san = &tlsv3.SubjectAltNameMatcher{SanType: tlsv3.SubjectAltNameMatcher_URI, Matcher: exact(identity.Workload(x.TrustDomain, set.Tenant, set.Environment, workload).String())}
		common.TlsCertificates = []*tlsv3.TlsCertificate{{CertificateChain: file(up.Cert), PrivateKey: file(up.Key)}}
	} else if net.ParseIP(u.Hostname()) != nil {
		san.SanType = tlsv3.SubjectAltNameMatcher_IP_ADDRESS
	}
	common.ValidationContextType = &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
		TrustedCa: file(up.CA), MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{san}}}
	ctx := &tlsv3.UpstreamTlsContext{CommonTlsContext: common}
	if net.ParseIP(u.Hostname()) == nil {
		ctx.Sni = u.Hostname()
	}
	c.TransportSocket, err = tlsSocket(ctx)
	return c, err
}

func exact(s string) *matcherv3.StringMatcher {
	return &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: s}}
}

func (x *XDS) version() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.last
}
