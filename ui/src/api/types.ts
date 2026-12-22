// Shapes of what the control API returns. They mirror the Go types of
// internal/control one to one; nothing here is derived or invented.

export interface PolicyRef {
  number: number
  hash: string
}

export interface Me {
  tenant: string
  subject: string
  name: string
  groups: string[] | null
  roles: string[] | null
  stitRoles: string[] | null
  strongAuth: boolean
  authTime: string
  environment: string
}

export interface Rollout {
  stable?: PolicyRef
  candidate?: PolicyRef
  releaseId?: string
}

export interface OverviewRisk {
  service: string
  severity: string
  worst: string
  level: number
}

export interface Overview {
  environment: string
  levels: number[]
  services: number
  risks: OverviewRisk[]
  unknown: number
  findings: number
  nextStep: string
  rollout: Rollout
  instances: { total: number; silent: number; revocationsBehind: number }
  activeSessions: number
  openIncidents: number
  revocationEpoch: number
  revision?: number
}

export type CheckStatus = 'ok' | 'missing' | 'stale' | 'unknown'

export interface Check {
  level: number
  name: string
  status: CheckStatus | string
  detail?: string
}

export interface Coverage {
  level: number
  name: string
  checks: Check[]
  residual: string
  evidenceAge?: string
  oldestProof?: string
}

export interface ServiceView {
  name: string
  kind: string
  site: string
  owner: string
  protocol?: string
  exposure?: string
  classification?: string
  critical?: boolean
  workload?: string
  coverage: Coverage
  worst: string
  worstSeverity?: string
  unknown: number
  findings: number
  frozen?: boolean
}

export interface ServiceList {
  environment: string
  services: ServiceView[]
  revision?: number
  next?: string
}

export interface Hop {
  from: string
  to: string
  via: string
  detail?: string
}

export interface Bound {
  maxRows?: number
  fields?: string[]
  perPrincipalPerMinute?: number
  perTenantPerMinute?: number
  maxAmount?: number
  amountPerDay?: number
  sessionSeconds?: number
  unbounded?: boolean
  summary: string
}

export interface ExposurePath {
  target: string
  kind: string
  access: string[]
  scope: string
  hops: Hop[]
  bound: Bound
  grantedBy: string[]
  confirmed: boolean
  condition?: string
  severity: string
}

export interface ExposureUnknown {
  what: string
  why: string
  resolve: string
}

export interface ExposureReport {
  service: string
  workload?: string
  scenario: string
  principal?: string
  revision: number
  policyHash: string
  coverage: Coverage
  paths: ExposurePath[] | null
  unknown: ExposureUnknown[] | null
  worst: string
  cutOff: string
}

export interface Approval {
  environment: string
  hash: string
  approver: string
  role: string
  comment?: string
  at: string
}

export interface PolicyIssue {
  severity: string
  code: string
  ref?: string
  message: string
}

export type RevisionState = 'proposed' | 'approved' | 'rolling' | 'active'

export interface Revision {
  environment: string
  number: number
  hash: string
  author: string
  summary?: string
  createdAt: string
  approvals: Approval[]
  state: RevisionState | string
  source?: string
  issues?: PolicyIssue[]
}

export interface ValidationResult {
  valid: boolean
  hash: string
  issues: PolicyIssue[]
  summary: Record<string, number>
}

export interface CreatedRevision {
  environment: string
  number: number
  hash: string
  author: string
  issues: PolicyIssue[]
  summary: Record<string, number>
  existed: boolean
}

export interface SimulationChange {
  kind: string
  subject: string
  action: string
  resource: string
  before: string
  after: string
  count: number
}

export interface SimulationReport {
  samples: number
  from?: string
  to?: string
  unchanged: number
  newAllows: number
  newDenials: number
  changes: SimulationChange[] | null
  affected: string[] | null
  blindSpots: string[] | null
  rights: { added: string[] | null; removed: string[] | null }
  breaksManagement: string[] | null
  exceedsLimits?: string[] | null
}

export interface Simulation {
  environment: string
  candidate: string
  report: SimulationReport
}

export interface Release {
  id: string
  environment: string
  policy: PolicyRef
  previous?: PolicyRef
  rollbackOf?: number
  state: 'rolling' | 'completed' | 'halted' | string
  stages: number[]
  stage: number
  stageSince: string
  reason?: string
  note?: string
  createdBy: string
  createdAt: string
  finishedAt?: string
}

export interface ReleaseInstance {
  name: string
  kind: string
  site?: string
  targeted: boolean
  status: 'confirmed' | 'pending' | 'rejected' | 'silent' | 'not-targeted' | string
  reason?: string
  policy?: PolicyRef
  lastSeen: string
}

export interface ReleaseView {
  release: Release
  percent: number
  instances: ReleaseInstance[]
  counts: Record<string, number>
}

export interface ReleaseList {
  environment: string
  rollout: Rollout
  releases: Release[]
}

export interface Session {
  id: string
  environment: string
  subject: string
  service: string
  site: string
  purpose?: string
  policy: string
  device: string
  grant: string
  critical?: boolean
  breakGlass?: boolean
  startedAt: string
  expiresAt: string
  revokedAt?: string
  revokedBy?: string
  reason?: string
  incident?: string
  state: 'active' | 'expired' | 'revoked' | string
}

export interface RevocationAccepted {
  session?: string
  subject?: string
  epoch: number
  confirmations?: string
}

export interface RevocationStatus {
  environment: string
  epoch: number
  current: number
  confirmed: string[]
  pending: string[]
  complete: boolean
  revoked: { sessions: number; grants: number; keys: number; subjects: number }
}

export interface Recovery {
  environment: string
  detectedAt: string
  instance: string
  held: number
  reported: number
}

export interface RecoveryState {
  consistent: boolean
  recovery: Recovery | null
}

export interface Delegation {
  id: string
  environment: string
  owner: string
  agent: string
  task: string
  parent?: string
  root: string
  depth: number
  tools: string[]
  budget: number
  spent: number
  key: string
  groups?: string[]
  roles?: string[]
  createdAt: string
  expiresAt: string
  revokedAt?: string
}

export interface Issued {
  revision: number
  hash: string
  policy: PolicyRef
  target: string
  at: string
  notAfter: string
  epoch: number
}

export interface BundleAck {
  instance: string
  revision: number
  hash?: string
  status: string
  reason?: string
  at: number
}

export interface Instance {
  name: string
  kind: string
  site?: string
  version: string
  identity: string
  lastSeen: string
  firstSeen: string
  revision: number
  bundleHash?: string
  revocationEpoch: number
  issued?: Issued | null
  ack?: BundleAck | null
  active?: PolicyRef | null
  eventsAcked: number
  eventGaps: number
  decisions?: number
  decisionP99Ms?: number
  health: 'healthy' | 'silent' | 'revocations-behind' | 'bundle-rejected' | 'pending' | string
  clockSkewSeconds?: number
  hasInventory: boolean
}

export interface InstanceList {
  environment: string
  revocationEpoch: number
  instances: Instance[]
}

export interface Finding {
  id: string
  kind: string
  subject: string
  detail: string
  severity: string
  seenAt: string
}

export interface Evidence {
  id: string
  subject: string
  claim: string
  passed: boolean
  active: boolean
  policyHash: string
  imageDigest?: string
  network?: string
  source: string
  reference?: string
  collectedAt: string
  expiresAt: string
  detail?: string
  instance?: string
  by?: string
  results?: unknown
}

export interface Incident {
  id: string
  title: string
  service?: string
  severity: string
  openedBy: string
  openedAt: string
  closedAt?: string
  closedBy?: string
  summary?: string
  recovered?: string[]
}

export interface AuditEvent {
  tenant: string
  seq: number
  id: string
  time: string
  source: string
  sourceSeq?: number
  actor?: string
  action: string
  resource?: string
  outcome: string
  reason?: string
  traceId?: string
  detail?: unknown
  prevHash: string
  hash: string
}

export interface IncidentDetail {
  incident: Incident
  timeline: AuditEvent[]
  serviceFrozen: boolean
}

export interface ContainResult {
  incident: string
  action: string
  service: string
  endedSessions: string[] | null
  epoch: number
}

export interface AuditPage {
  events: AuditEvent[]
  next?: number
}

export interface AuditVerification {
  result: { events: number; checkpoints: number; lastSeq: number; ok: boolean; problem?: string }
  anchored: boolean
}

export interface Checkpoint {
  tenant: string
  seq: number
  hash: string
  time: number
}

export interface Invariant {
  service: string
  principal: string
}

/** Who may be given a service or an operation at all, whatever a policy grants. */
export interface Limit {
  service?: string
  operation?: string
  only: string[] | null
}

export interface Management {
  environment: string
  invariants: Invariant[] | null
  limits?: Limit[] | null
  version: number
}

export interface Draft {
  environment: string
  source: string
  updatedBy: string
  version: number
}

export interface Device {
  id: string
  subject: string
  name: string
  createdAt: string
}

export interface OperationApprovalClaims {
  jti: string
  aud: string
  svc: string
  op: string
  res: string
  phash?: string
  amt: number
  intent: string
  sub: string
  apr: string
  iat: number
  exp: number
}

export interface OperationApproval {
  approval: string
  claims: OperationApprovalClaims
}

/** Where the approval page is configured, a request waits there for the key. */
export interface ApprovalRequest {
  request: string
  state: 'pending' | 'approved' | 'refused' | 'expired'
  expiresAt: string
  url?: string
  approval?: string
  claims?: OperationApprovalClaims
}

export interface BreakGlassResult {
  session: Session
  audience: string
  expiresAt: string
  relays: string[] | null
}

/** A key the signed-in person has registered. */
export interface Passkey {
  id: string
  /** Bound to its device: by its maker's word with attestation, by its own without. */
  hardware: boolean
  /** The model its maker names, if that is one configured. */
  model?: string
  created?: string
  lastUsed?: string
}

export interface PasskeyList {
  passkeys: Passkey[]
  /** Hardware keys needed to approve and release policy; 0: no such rule. */
  required: number
  /** Only keys whose maker vouches for them count as hardware keys. */
  attestation?: boolean
}
