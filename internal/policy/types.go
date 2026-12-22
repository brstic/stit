// Package policy defines the declarative STIT policy model (apiVersion
// stit/v1), parses it strictly and compiles a set of documents into the form
// that enforcement points evaluate.
//
// The model is intentionally closed: every kind, field and check name is
// typed and known at publication time. An unknown field, a partially loaded
// document or an incompatible version is rejected when the policy is
// published, never discovered at decision time.
package policy

import (
	"slices"

	"github.com/brstic/stit/internal/schema"
)

// APIVersion is the only accepted apiVersion.
const APIVersion = "stit/v1"

// Kinds.
const (
	KindService         = "Service"
	KindWorkload        = "Workload"
	KindAccessPolicy    = "AccessPolicy"
	KindOperationPolicy = "OperationPolicy"
	KindRoutePolicy     = "RoutePolicy"
	KindEgressPolicy    = "EgressPolicy"
	KindMandatoryDeny   = "MandatoryDeny"
	KindPolicyTest      = "PolicyTest"
)

// Metadata identifies a document.
type Metadata struct {
	Tenant      string            `yaml:"tenant" json:"tenant"`
	Environment string            `yaml:"environment" json:"environment"`
	Name        string            `yaml:"name" json:"name"`
	Revision    int64             `yaml:"revision,omitempty" json:"revision,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
}

// Service is an entry in the registry of reachable things. The destination is
// fixed here by the owner; a client can only name the service.
type Service struct {
	Metadata Metadata    `yaml:"metadata" json:"metadata"`
	Spec     ServiceSpec `yaml:"spec" json:"spec"`
}

// ProtocolUDP marks a service that is reached with datagrams. All others are
// byte streams over TCP.
const ProtocolUDP = "udp"

// ProtocolModbus marks an industrial device; ServiceSpec.Modbus says what may
// be read from it.
const ProtocolModbus = "modbus"

// ServiceSpec is the body of a Service.
type ServiceSpec struct {
	Owner          string        `yaml:"owner" json:"owner"`
	Site           string        `yaml:"site" json:"site"`
	Protocol       string        `yaml:"protocol" json:"protocol"`
	Destination    string        `yaml:"destination,omitempty" json:"destination,omitempty"`
	Exposure       string        `yaml:"exposure" json:"exposure"`
	Classification string        `yaml:"classification" json:"classification"`
	Critical       bool          `yaml:"critical,omitempty" json:"critical,omitempty"`
	Workload       string        `yaml:"workload,omitempty" json:"workload,omitempty"`
	Limits         ServiceLimits `yaml:"limits,omitempty" json:"limits,omitempty"`
	// SQL is enforced by stit-sqlproxy in front of a PostgreSQL database.
	SQL *SQLRule `yaml:"sql,omitempty" json:"sql,omitempty"`
	// Modbus is enforced by the connector.
	Modbus *ModbusRule `yaml:"modbus,omitempty" json:"modbus,omitempty"`
}

// ModbusRule says what may be read from an industrial device. Writing cannot
// be allowed.
type ModbusRule struct {
	Units []int         `yaml:"units" json:"units"`
	Read  []ModbusRange `yaml:"read" json:"read"`
	// MaxRequestsPerSecond counts for the service, over all flows of one
	// connector.
	MaxRequestsPerSecond int `yaml:"maxRequestsPerSecond" json:"maxRequestsPerSecond"`
}

// ModbusRange is Count values of a table, starting at address From, as it is
// sent (from 0).
type ModbusRange struct {
	Table string `yaml:"table" json:"table"`
	From  int    `yaml:"from" json:"from"`
	Count int    `yaml:"count" json:"count"`
}

// SQLRule says which groups of statements a database service accepts and
// how much one statement and one connection may return.
type SQLRule struct {
	// Groups are read, write, ddl and admin; none implies another.
	Groups []string `yaml:"groups" json:"groups"`
	// MaxRows bounds the rows one statement returns.
	MaxRows int64 `yaml:"maxRows" json:"maxRows"`
	// MaxRowsPerConnection and MaxBytesPerConnection bound what a whole
	// connection returns, however it is split into statements.
	MaxRowsPerConnection  int64 `yaml:"maxRowsPerConnection" json:"maxRowsPerConnection"`
	MaxBytesPerConnection int64 `yaml:"maxBytesPerConnection" json:"maxBytesPerConnection"`
	// StatementTimeoutSeconds is set on the database session.
	StatementTimeoutSeconds int `yaml:"statementTimeoutSeconds" json:"statementTimeoutSeconds"`
}

// ServiceLimits bound individual tunnelled flows.
type ServiceLimits struct {
	MaxFlowsPerSession    int `yaml:"maxFlowsPerSession,omitempty" json:"maxFlowsPerSession,omitempty"`
	IdleTimeoutSeconds    int `yaml:"idleTimeoutSeconds,omitempty" json:"idleTimeoutSeconds,omitempty"`
	ConnectTimeoutSeconds int `yaml:"connectTimeoutSeconds,omitempty" json:"connectTimeoutSeconds,omitempty"`
}

// Workload describes one application process: what it is, how it is
// contained and which rights it holds directly.
type Workload struct {
	Metadata Metadata     `yaml:"metadata" json:"metadata"`
	Spec     WorkloadSpec `yaml:"spec" json:"spec"`
}

// WorkloadSpec is the body of a Workload.
type WorkloadSpec struct {
	Owner       string    `yaml:"owner" json:"owner"`
	Site        string    `yaml:"site" json:"site"`
	Runtime     string    `yaml:"runtime" json:"runtime"`
	ImageDigest string    `yaml:"imageDigest" json:"imageDigest"`
	Profile     string    `yaml:"profile" json:"profile"`
	Sandbox     Sandbox   `yaml:"sandbox" json:"sandbox"`
	Holds       []Holding `yaml:"holds,omitempty" json:"holds,omitempty"`
	Probes      []Probe   `yaml:"probes,omitempty" json:"probes,omitempty"`
	// OnWeakIsolation says what happens when the host agent finds the sandbox
	// off or one of the probes failing: "report" (default), or "revoke": the
	// workload's certificates are void and its services frozen until people
	// put it right.
	OnWeakIsolation string `yaml:"onWeakIsolation,omitempty" json:"onWeakIsolation,omitempty"`
}

// Holding is a right the process itself possesses (a database role, a key, a
// token). Holdings are what an attacker inherits the moment the process is
// taken over, so they are the starting edges of the exposure graph.
type Holding struct {
	Resource string   `yaml:"resource" json:"resource"`
	Access   []string `yaml:"access" json:"access"`
	// Via is "direct" when the credential lives in the process and "broker"
	// when the process can only ask a broker for named operations.
	Via string `yaml:"via" json:"via"`
	// Scope is how far the right reaches: all, tenant or object.
	Scope string `yaml:"scope" json:"scope"`
	Note  string `yaml:"note,omitempty" json:"note,omitempty"`
}

// Sandbox is the execution containment declared for a workload. It is turned
// into a launcher profile, a systemd unit and network rules.
type Sandbox struct {
	User        *SandboxUser  `yaml:"user,omitempty" json:"user,omitempty"`
	ReadOnly    []string      `yaml:"readOnly,omitempty" json:"readOnly,omitempty"`
	ReadWrite   []string      `yaml:"readWrite,omitempty" json:"readWrite,omitempty"`
	Execute     []string      `yaml:"execute,omitempty" json:"execute,omitempty"`
	ConnectTCP  []int         `yaml:"connectTcpPorts,omitempty" json:"connectTcpPorts,omitempty"`
	BindTCP     []int         `yaml:"bindTcpPorts,omitempty" json:"bindTcpPorts,omitempty"`
	Limits      SandboxLimits `yaml:"limits" json:"limits"`
	DenySyscall []string      `yaml:"denySyscalls,omitempty" json:"denySyscalls,omitempty"`
	AllowJIT    bool          `yaml:"allowJit,omitempty" json:"allowJit,omitempty"`
	EnvAllow    []string      `yaml:"envAllow,omitempty" json:"envAllow,omitempty"`
	Require     []string      `yaml:"require,omitempty" json:"require,omitempty"`
}

// PrivateNetwork reports whether the workload gets a network of its own that
// has nothing but a loopback interface. It is reached over Unix sockets.
func (w *Workload) PrivateNetwork() bool {
	return slices.Contains(w.Spec.Sandbox.Require, "private_network")
}

// SandboxUser is the dedicated account the workload runs as.
type SandboxUser struct {
	UID int `yaml:"uid" json:"uid"`
	GID int `yaml:"gid" json:"gid"`
}

// SandboxLimits are mandatory resource ceilings.
type SandboxLimits struct {
	MemoryMiB    int `yaml:"memoryMiB" json:"memoryMiB"`
	CPUPercent   int `yaml:"cpuPercent,omitempty" json:"cpuPercent,omitempty"`
	MaxProcesses int `yaml:"maxProcesses" json:"maxProcesses"`
	MaxOpenFiles int `yaml:"maxOpenFiles,omitempty" json:"maxOpenFiles,omitempty"`
	MaxFileMiB   int `yaml:"maxFileMiB,omitempty" json:"maxFileMiB,omitempty"`
	LogMiB       int `yaml:"logMiB,omitempty" json:"logMiB,omitempty"`
	DiskMiB      int `yaml:"diskMiB,omitempty" json:"diskMiB,omitempty"`
}

// Probe is one negative (or positive) isolation test executed from inside
// the sandbox with the workload's own identity.
type Probe struct {
	ID      string `yaml:"id" json:"id"`
	Kind    string `yaml:"kind" json:"kind"`
	Path    string `yaml:"path,omitempty" json:"path,omitempty"`
	Address string `yaml:"address,omitempty" json:"address,omitempty"`
	Expect  string `yaml:"expect" json:"expect"`
}

// AccessPolicy lets principals open sessions to one private service.
type AccessPolicy struct {
	Metadata Metadata         `yaml:"metadata" json:"metadata"`
	Spec     AccessPolicySpec `yaml:"spec" json:"spec"`
}

// AccessPolicySpec is the body of an AccessPolicy.
type AccessPolicySpec struct {
	Service                 string        `yaml:"service" json:"service"`
	Principals              []string      `yaml:"principals" json:"principals"`
	Purposes                []string      `yaml:"purposes,omitempty" json:"purposes,omitempty"`
	RequireDevice           bool          `yaml:"requireDevice,omitempty" json:"requireDevice,omitempty"`
	RequireFreshAuthSeconds int           `yaml:"requireFreshAuthSeconds,omitempty" json:"requireFreshAuthSeconds,omitempty"`
	MaxRisk                 string        `yaml:"maxRisk,omitempty" json:"maxRisk,omitempty"`
	MaxSessionSeconds       int           `yaml:"maxSessionSeconds" json:"maxSessionSeconds"`
	Window                  *TimeWindow   `yaml:"window,omitempty" json:"window,omitempty"`
	Budgets                 AccessBudgets `yaml:"budgets,omitempty" json:"budgets,omitempty"`
	OnDependencyFailure     string        `yaml:"onDependencyFailure" json:"onDependencyFailure"`
}

// TimeWindow restricts when sessions may start.
type TimeWindow struct {
	Days     []string `yaml:"days,omitempty" json:"days,omitempty"`
	From     string   `yaml:"from" json:"from"`
	To       string   `yaml:"to" json:"to"`
	Timezone string   `yaml:"timezone" json:"timezone"`
}

// AccessBudgets bound session creation.
type AccessBudgets struct {
	SessionsPerPrincipalPerHour int `yaml:"sessionsPerPrincipalPerHour,omitempty" json:"sessionsPerPrincipalPerHour,omitempty"`
	SessionsPerServicePerHour   int `yaml:"sessionsPerServicePerHour,omitempty" json:"sessionsPerServicePerHour,omitempty"`
}

// OperationPolicy authorises one named business operation through a broker.
type OperationPolicy struct {
	Metadata Metadata            `yaml:"metadata" json:"metadata"`
	Spec     OperationPolicySpec `yaml:"spec" json:"spec"`
}

// OperationPolicySpec is the body of an OperationPolicy.
type OperationPolicySpec struct {
	Workload  string           `yaml:"workload" json:"workload"`
	Principal string           `yaml:"principal" json:"principal"`
	Operation string           `yaml:"operation" json:"operation"`
	Resource  string           `yaml:"resource" json:"resource"`
	Checks    []string         `yaml:"checks" json:"checks"`
	Grant     GrantSpec        `yaml:"grant" json:"grant"`
	Result    ResultSpec       `yaml:"result,omitempty" json:"result,omitempty"`
	Budgets   OperationBudgets `yaml:"budgets" json:"budgets"`
	Limits    OperationLimits  `yaml:"limits,omitempty" json:"limits,omitempty"`
	Binding   bool             `yaml:"binding,omitempty" json:"binding,omitempty"`
	// DeferSeconds lets a binding operation that finds its budget empty wait
	// that long for its turn instead of being refused.
	DeferSeconds        int    `yaml:"deferSeconds,omitempty" json:"deferSeconds,omitempty"`
	OnDependencyFailure string `yaml:"onDependencyFailure" json:"onDependencyFailure"`
}

// GrantSpec shapes the grant issued on an allow decision.
type GrantSpec struct {
	Audience        string `yaml:"audience" json:"audience"`
	TTLSeconds      int    `yaml:"ttlSeconds" json:"ttlSeconds"`
	MaxUses         int    `yaml:"maxUses" json:"maxUses"`
	BindToClientKey bool   `yaml:"bindToClientKey" json:"bindToClientKey"`
}

// ResultSpec limits what the operation may return.
type ResultSpec struct {
	MaxRows  int      `yaml:"maxRows,omitempty" json:"maxRows,omitempty"`
	Fields   []string `yaml:"fields,omitempty" json:"fields,omitempty"`
	MaxBytes int64    `yaml:"maxBytes,omitempty" json:"maxBytes,omitempty"`
}

// OperationBudgets are cost ceilings per minute. Cost defaults to 1 unit.
type OperationBudgets struct {
	Cost               int `yaml:"cost,omitempty" json:"cost,omitempty"`
	PrincipalPerMinute int `yaml:"principalPerMinute" json:"principalPerMinute"`
	TenantPerMinute    int `yaml:"tenantPerMinute" json:"tenantPerMinute"`
	ServicePerMinute   int `yaml:"servicePerMinute,omitempty" json:"servicePerMinute,omitempty"`
}

// OperationLimits bound the business effect itself.
type OperationLimits struct {
	// MaxAmount is the largest amount (integer minor units) one operation
	// may move; zero means the operation carries no amount.
	MaxAmount int64 `yaml:"maxAmount,omitempty" json:"maxAmount,omitempty"`
	// ApprovalAbove requires an independent confirmation above this amount.
	ApprovalAbove int64 `yaml:"approvalAbove,omitempty" json:"approvalAbove,omitempty"`
	// Approver is the principal that may give that confirmation. Required
	// with ApprovalAbove; the requester can never approve their own request.
	Approver string `yaml:"approver,omitempty" json:"approver,omitempty"`
	// TenantAmountPerDay caps the cumulative amount per tenant and day.
	TenantAmountPerDay int64 `yaml:"tenantAmountPerDay,omitempty" json:"tenantAmountPerDay,omitempty"`
}

// RoutePolicy is the positive description of a public HTTP surface.
type RoutePolicy struct {
	Metadata Metadata        `yaml:"metadata" json:"metadata"`
	Spec     RoutePolicySpec `yaml:"spec" json:"spec"`
}

// RoutePolicySpec is the body of a RoutePolicy.
type RoutePolicySpec struct {
	Workload string      `yaml:"workload" json:"workload"`
	Hosts    []string    `yaml:"hosts" json:"hosts"`
	Limits   RouteLimits `yaml:"limits" json:"limits"`
	Routes   []Route     `yaml:"routes" json:"routes"`
	Budgets  RouteBudget `yaml:"budgets" json:"budgets"`
}

// RouteLimits are the cheap checks applied before anything else.
type RouteLimits struct {
	MaxHeaderBytes       int   `yaml:"maxHeaderBytes" json:"maxHeaderBytes"`
	MaxBodyBytes         int64 `yaml:"maxBodyBytes" json:"maxBodyBytes"`
	MaxDecompressedBytes int64 `yaml:"maxDecompressedBytes,omitempty" json:"maxDecompressedBytes,omitempty"`
	HeaderTimeoutMillis  int   `yaml:"headerTimeoutMillis" json:"headerTimeoutMillis"`
	MaxResponseBytes     int64 `yaml:"maxResponseBytes,omitempty" json:"maxResponseBytes,omitempty"`
}

// RouteBudget is the weighted request budget per minute.
type RouteBudget struct {
	ClientPerMinute  int `yaml:"clientPerMinute" json:"clientPerMinute"`
	ServicePerMinute int `yaml:"servicePerMinute" json:"servicePerMinute"`
}

// Route is one allowed method and path.
type Route struct {
	ID           string         `yaml:"id" json:"id"`
	Methods      []string       `yaml:"methods" json:"methods"`
	Path         string         `yaml:"path" json:"path"`
	Match        string         `yaml:"match,omitempty" json:"match,omitempty"`
	Auth         string         `yaml:"auth" json:"auth"`
	Principal    string         `yaml:"principal,omitempty" json:"principal,omitempty"`
	Cost         int            `yaml:"cost,omitempty" json:"cost,omitempty"`
	MaxBodyBytes int64          `yaml:"maxBodyBytes,omitempty" json:"maxBodyBytes,omitempty"`
	ContentTypes []string       `yaml:"contentTypes,omitempty" json:"contentTypes,omitempty"`
	Request      *schema.Schema `yaml:"request,omitempty" json:"request,omitempty"`
	Response     *schema.Schema `yaml:"response,omitempty" json:"response,omitempty"`
	// Contract says what happens to a body that does not match Request or
	// Response: "enforce" (the default) refuses it, "report" records it and
	// lets it through, for finding out what a legacy application really
	// sends. Nothing else is relaxed.
	Contract  string     `yaml:"contract,omitempty" json:"contract,omitempty"`
	Static    bool       `yaml:"static,omitempty" json:"static,omitempty"`
	Sensitive bool       `yaml:"sensitive,omitempty" json:"sensitive,omitempty"`
	Webhook   *Webhook   `yaml:"webhook,omitempty" json:"webhook,omitempty"`
	WebSocket *WebSocket `yaml:"websocket,omitempty" json:"websocket,omitempty"`
	Upload    *Upload    `yaml:"upload,omitempty" json:"upload,omitempty"`
}

// Webhook verifies a signature over the raw request bytes before any
// transformation.
type Webhook struct {
	SignatureHeader string `yaml:"signatureHeader" json:"signatureHeader"`
	SecretRef       string `yaml:"secretRef" json:"secretRef"`
	ToleranceSecs   int    `yaml:"toleranceSeconds,omitempty" json:"toleranceSeconds,omitempty"`
}

// WebSocket bounds an upgraded connection.
type WebSocket struct {
	MaxSeconds      int   `yaml:"maxSeconds" json:"maxSeconds"`
	MaxMessages     int   `yaml:"maxMessages" json:"maxMessages"`
	MaxMessageBytes int64 `yaml:"maxMessageBytes" json:"maxMessageBytes"`
}

// Upload sends bodies to quarantine instead of the application.
type Upload struct {
	MaxBytes       int64    `yaml:"maxBytes" json:"maxBytes"`
	ContentTypes   []string `yaml:"contentTypes" json:"contentTypes"`
	MaxArchiveRate int      `yaml:"maxArchiveRatio,omitempty" json:"maxArchiveRatio,omitempty"`
}

// EgressPolicy lists the only new outbound connections a workload may open.
type EgressPolicy struct {
	Metadata Metadata         `yaml:"metadata" json:"metadata"`
	Spec     EgressPolicySpec `yaml:"spec" json:"spec"`
}

// EgressPolicySpec is the body of an EgressPolicy.
type EgressPolicySpec struct {
	Workload string       `yaml:"workload" json:"workload"`
	Allow    []EgressRule `yaml:"allow" json:"allow"`
}

// EgressRule allows either a registered service or an external host. HTTP
// method and path restrictions need the application level intermediary; a
// rule without them only constrains the network destination.
type EgressRule struct {
	Service string   `yaml:"service,omitempty" json:"service,omitempty"`
	Host    string   `yaml:"host,omitempty" json:"host,omitempty"`
	Ports   []int    `yaml:"ports,omitempty" json:"ports,omitempty"`
	Methods []string `yaml:"methods,omitempty" json:"methods,omitempty"`
	Paths   []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Purpose string   `yaml:"purpose,omitempty" json:"purpose,omitempty"`
	// PerMinute caps new connections (or requests through the intermediary).
	PerMinute int `yaml:"perMinute,omitempty" json:"perMinute,omitempty"`
}

// MandatoryDeny is a prohibition that no tenant level allow can override.
type MandatoryDeny struct {
	Metadata Metadata          `yaml:"metadata" json:"metadata"`
	Spec     MandatoryDenySpec `yaml:"spec" json:"spec"`
}

// MandatoryDenySpec is the body of a MandatoryDeny. Empty selector lists
// match everything; a deny with all selectors empty is rejected.
type MandatoryDenySpec struct {
	Principals []string `yaml:"principals,omitempty" json:"principals,omitempty"`
	Workloads  []string `yaml:"workloads,omitempty" json:"workloads,omitempty"`
	Operations []string `yaml:"operations,omitempty" json:"operations,omitempty"`
	Services   []string `yaml:"services,omitempty" json:"services,omitempty"`
	Resources  []string `yaml:"resources,omitempty" json:"resources,omitempty"`
	Reason     string   `yaml:"reason" json:"reason"`
}

// PolicyTest states what the policy around it must decide. It grants
// nothing. A policy whose tests fail is not stored and not signed.
type PolicyTest struct {
	Metadata Metadata       `yaml:"metadata" json:"metadata"`
	Spec     PolicyTestSpec `yaml:"spec" json:"spec"`
}

// PolicyTestSpec is the body of a PolicyTest.
type PolicyTestSpec struct {
	// At is the moment the cases happen (RFC 3339), so that the outcome does
	// not depend on when the tests run. Default: DefaultTestTime.
	At    string     `yaml:"at,omitempty" json:"at,omitempty"`
	Cases []TestCase `yaml:"cases" json:"cases"`
}

// DefaultTestTime is a Wednesday at noon UTC.
const DefaultTestTime = "2026-01-07T12:00:00Z"

// TestCase is one question and the answer expected. Exactly one of Access,
// Operation, Route and Egress is asked. Budgets are never exhausted.
type TestCase struct {
	Name      string         `yaml:"name" json:"name"`
	As        *TestIdentity  `yaml:"as,omitempty" json:"as,omitempty"`
	Access    *TestAccess    `yaml:"access,omitempty" json:"access,omitempty"`
	Operation *TestOperation `yaml:"operation,omitempty" json:"operation,omitempty"`
	Route     *TestRoute     `yaml:"route,omitempty" json:"route,omitempty"`
	Egress    *TestEgress    `yaml:"egress,omitempty" json:"egress,omitempty"`
	// Expect is allow, deny or approval (allowed once somebody approves).
	Expect string `yaml:"expect" json:"expect"`
	// Reason is the reason code expected with deny; empty accepts any.
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// TestIdentity is a signed-in caller. Without one the caller is anonymous.
type TestIdentity struct {
	Subject string `yaml:"subject" json:"subject"`
	// Tenant is the caller's organisation, by default the policy's own.
	Tenant string   `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	Groups []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Roles  []string `yaml:"roles,omitempty" json:"roles,omitempty"`
	Agent  string   `yaml:"agent,omitempty" json:"agent,omitempty"`
	// Workload is the application that calls with its own identity.
	Workload string `yaml:"workload,omitempty" json:"workload,omitempty"`
	// Device says that the caller proved a registered device.
	Device bool `yaml:"device,omitempty" json:"device,omitempty"`
	// SignedInSecondsAgo is the age of the sign-in.
	SignedInSecondsAgo int `yaml:"signedInSecondsAgo,omitempty" json:"signedInSecondsAgo,omitempty"`
	// Risk is low, medium or high. Empty means no signal.
	Risk string `yaml:"risk,omitempty" json:"risk,omitempty"`
}

// TestAccess asks for a session to a private service.
type TestAccess struct {
	Service string `yaml:"service" json:"service"`
	Purpose string `yaml:"purpose,omitempty" json:"purpose,omitempty"`
}

// TestOperation asks for a business operation on one object.
type TestOperation struct {
	Workload  string       `yaml:"workload" json:"workload"`
	Operation string       `yaml:"operation" json:"operation"`
	Resource  TestResource `yaml:"resource" json:"resource"`
	Amount    int64        `yaml:"amount,omitempty" json:"amount,omitempty"`
}

// TestResource is the object as its owner's database would describe it.
type TestResource struct {
	Type string `yaml:"type" json:"type"`
	ID   string `yaml:"id,omitempty" json:"id,omitempty"`
	// Missing says that there is no such object.
	Missing bool `yaml:"missing,omitempty" json:"missing,omitempty"`
	// Tenant is the organisation of the object, by default the policy's own.
	Tenant string `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	Owner  string `yaml:"owner,omitempty" json:"owner,omitempty"`
	// Attrs are the facts the checks look at, such as paid or refunded.
	Attrs map[string]bool `yaml:"attrs,omitempty" json:"attrs,omitempty"`
}

// TestRoute sends a public HTTP request.
type TestRoute struct {
	Host   string `yaml:"host" json:"host"`
	Method string `yaml:"method" json:"method"`
	Path   string `yaml:"path" json:"path"`
}

// TestEgress opens a connection from a workload to a service or a host.
type TestEgress struct {
	Workload string `yaml:"workload" json:"workload"`
	Service  string `yaml:"service,omitempty" json:"service,omitempty"`
	Host     string `yaml:"host,omitempty" json:"host,omitempty"`
	IP       string `yaml:"ip,omitempty" json:"ip,omitempty"`
	Port     int    `yaml:"port,omitempty" json:"port,omitempty"`
	Method   string `yaml:"method,omitempty" json:"method,omitempty"`
	Path     string `yaml:"path,omitempty" json:"path,omitempty"`
}
