// English names for the codes the API uses. A code without an entry is shown
// as it is: the console never replaces something it does not know with a
// guess.

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral' | 'unknown'

function lookup(map: Record<string, string>, code: string | undefined | null): string {
  if (!code) return '—'
  return map[code] ?? code
}

const roles: Record<string, string> = {
  'service-owner': 'Service owner',
  'security-reviewer': 'Security reviewer',
  operator: 'Operator',
  auditor: 'Auditor',
  'break-glass': 'Break-glass',
}
export const roleLabel = (r: string) => lookup(roles, r)

/** What each administrative role may do (specification §7.1). */
export const roleDuty: Record<string, string> = {
  'service-owner': 'Defines dependencies and proposes policy',
  'security-reviewer': 'Approves changes, but not their own proposals',
  operator: 'Starts approved releases and ends sessions',
  auditor: 'Reviews redacted decisions and evidence',
  'break-glass': 'Time-limited access to one service with an independent trail',
}

const revisionStates: Record<string, string> = {
  proposed: 'Proposed',
  approved: 'Approved',
  rolling: 'Rolling out',
  active: 'Active',
}
export const revisionStateLabel = (s: string) => lookup(revisionStates, s)
export function revisionStateTone(s: string): Tone {
  return s === 'active' ? 'ok' : s === 'rolling' ? 'info' : s === 'approved' ? 'neutral' : 'warn'
}

const releaseStates: Record<string, string> = { rolling: 'In progress', completed: 'Completed', halted: 'Halted' }
export const releaseStateLabel = (s: string) => lookup(releaseStates, s)
export function releaseStateTone(s: string): Tone {
  return s === 'completed' ? 'ok' : s === 'rolling' ? 'info' : s === 'halted' ? 'danger' : 'neutral'
}

const instanceStatuses: Record<string, string> = {
  confirmed: 'Confirmed',
  pending: 'Awaiting confirmation',
  rejected: 'Rejected the bundle',
  silent: 'Not responding',
  'not-targeted': 'Not in this stage',
}
export const instanceStatusLabel = (s: string) => lookup(instanceStatuses, s)
export function instanceStatusTone(s: string): Tone {
  return s === 'confirmed' ? 'ok' : s === 'pending' ? 'warn' : s === 'rejected' || s === 'silent' ? 'danger' : 'neutral'
}

const health: Record<string, string> = {
  healthy: 'Healthy',
  silent: 'Not responding',
  'revocations-behind': 'Behind on revocations',
  'bundle-rejected': 'Rejected the bundle',
  'clock-skew': 'Clock is off',
  pending: 'Awaiting bundle confirmation',
}
export const healthLabel = (s: string) => lookup(health, s)
export function healthTone(s: string): Tone {
  return s === 'healthy' ? 'ok' : s === 'pending' ? 'warn' : 'danger'
}

const acks: Record<string, string> = { active: 'applied', rejected: 'rejected', pending: 'received, not yet applied' }
export const ackLabel = (s: string) => lookup(acks, s)

const instanceKinds: Record<string, string> = { connector: 'Connector', agent: 'Agent', gateway: 'Gateway', broker: 'Broker', workload: 'Workload' }
export const instanceKindLabel = (s: string) => lookup(instanceKinds, s)

const sessionStates: Record<string, string> = { active: 'Active', expired: 'Expired', revoked: 'Revoked' }
export const sessionStateLabel = (s: string) => lookup(sessionStates, s)
export function sessionStateTone(s: string): Tone {
  return s === 'active' ? 'info' : s === 'revoked' ? 'danger' : 'neutral'
}

const severities: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
export const severityLabel = (s: string) => lookup(severities, s)
export function severityTone(s: string): Tone {
  return s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral'
}

const checkStatuses: Record<string, string> = { ok: 'Confirmed', missing: 'Missing', stale: 'Stale', unknown: 'Unknown' }
export const checkStatusLabel = (s: string) => lookup(checkStatuses, s)
export function checkStatusTone(s: string): Tone {
  return s === 'ok' ? 'ok' : s === 'missing' ? 'danger' : s === 'stale' ? 'warn' : 'unknown'
}

const exposures: Record<string, string> = { private: 'Private', public: 'Public' }
export const exposureLabel = (s: string | undefined) => lookup(exposures, s)

const classifications: Record<string, string> = { public: 'Public', internal: 'Internal', confidential: 'Confidential', restricted: 'Restricted' }
export const classificationLabel = (s: string | undefined) => lookup(classifications, s)

const scenarios: Record<string, string> = { 'process-takeover': 'Compromised workload', 'stolen-account': 'Stolen account' }
export const scenarioLabel = (s: string) => lookup(scenarios, s)

const vias: Record<string, string> = { holds: 'holds', operation: 'operation', egress: 'egress', access: 'access', listener: 'listener' }
export const viaLabel = (s: string) => lookup(vias, s)

const resourceKinds: Record<string, string> = { data: 'Data', secret: 'Secret', service: 'Service', external: 'External destination', files: 'Files' }
export const resourceKindLabel = (s: string) => lookup(resourceKinds, s)

const refKinds: Record<string, string> = {
  workload: 'Workload',
  broker: 'Broker',
  service: 'Service',
  group: 'Group',
  role: 'Role',
  user: 'User',
  agent: 'AI agent',
  files: 'Files',
  external: 'External destination',
  object: 'Object',
  secret: 'Secret',
  responses: 'Responses',
  network: 'Network',
  client: 'Client',
}
export const refKindLabel = (s: string) => lookup(refKinds, s)

const accessVerbs: Record<string, string> = { read: 'read', write: 'write', execute: 'execute', connect: 'connect', send: 'send' }
export const accessLabel = (s: string) => lookup(accessVerbs, s)

const scopes: Record<string, string> = { object: 'one object', tenant: 'whole organization', all: 'no scope limit' }
export const scopeLabel = (s: string) => lookup(scopes, s)

const claims: Record<string, string> = {
  'path-closed:ipv4': 'Direct path closed — IPv4',
  'path-closed:ipv6': 'Direct path closed — IPv6',
  'path-closed:segment': 'Direct path closed — private segment',
  'sandbox-isolation': 'Workload isolation (probe)',
  'recovery-test': 'Recovery test',
  'independent-review': 'Independent review',
}
export const claimLabel = (s: string) => lookup(claims, s)

const findingKinds: Record<string, string> = {
  'direct-listener': 'Direct listener',
  'network-opening': 'Open network path',
  'unapproved-dependency': 'Unapproved dependency',
  'unexpected-program': 'Unexpected program',
  'unverified-segment': 'Unverified segment',
}
export const findingKindLabel = (s: string) => lookup(findingKinds, s)

/** Reasons of decisions and refusals (decision.Reason* and handler codes). */
const reasons: Record<string, string> = {
  ok: 'Allowed',
  identity_unverified: 'Identity not verified',
  tenant_mismatch: 'Different organization',
  mandatory_deny: 'Mandatory deny',
  environment_mismatch: 'Different environment',
  policy_expired: 'Policy expired',
  no_matching_policy: 'No rule allows this',
  service_unknown: 'Unknown service',
  caller_not_declared_workload: 'Caller is not a declared workload',
  device_not_verified: 'Device not registered',
  authentication_too_old: 'Sign-in too old',
  risk_too_high: 'Risk too high',
  outside_time_window: 'Outside the time window',
  purpose_not_allowed: 'Purpose not allowed',
  object_not_accessible: 'Object not accessible',
  business_condition_not_met: 'Business condition not met',
  amount_exceeds_limit: 'Amount exceeds the limit',
  budget_exhausted: 'Budget exhausted',
  dependency_unavailable: 'Dependency unavailable',
  route_not_allowed: 'Route not allowed',
  method_not_allowed: 'Method not allowed',
  authentication_required: 'Sign-in required',
  egress_not_allowed: 'Egress not allowed',
  egress_destination_protected: 'Protected destination',
  evaluation_timeout: 'Decision timed out',
  service_frozen: 'Service frozen',
  session_revoked: 'Session revoked',
  delegation_ended: 'Task ended or revoked',
  delegation_invalid: 'Unknown task',
  delegation_budget_exhausted: 'Task budget exhausted',
  delegation_too_deep: 'Task chain too deep',
  tool_not_delegated: 'Tool not delegated',
  proof_key_mismatch: 'Key does not belong to the task',
  self_approval: 'Self-approval',
  not_an_approver: 'Role may not approve',
  approval_required: 'Approval missing',
  release_breaks_management: 'Release would break management access',
  release_exceeds_limits: 'Release would give rights that are off limits',
  bundle_rejected: 'Instance rejected the bundle',
  instance_silent: 'Instance stopped reporting',
  revocations_older_than_published: 'Revocations in the database older than published',
  events_missing: 'Events missing',
  state_older_than_reported_before: 'State older than previously reported',
}
export const reasonLabel = (s: string | undefined | null) => lookup(reasons, s)

/** Messages for failures of the console's own requests, by API error code. */
const errors: Record<string, string> = {
  network: 'The control plane is unreachable. Check your connection and try again.',
  forbidden: 'Your role is not permitted to do this.',
  not_found: 'The requested resource does not exist or is not available to you.',
  conflict: 'The resource has changed in the meantime or already exists.',
  internal: 'The request could not be completed. Keep the request ID for investigation.',
  authentication_required: 'Sign-in required.',
  token_rejected: 'Your sign-in is no longer valid. Sign in again.',
  subject_revoked: 'Access for this account has been revoked. Sign in again.',
  strong_authentication_required: 'This change requires signing in with a passkey or a hardware key.',
  hardware_key_required: 'Confirm this change with one of your hardware keys; the passkey you used is not one.',
  spare_key_required: 'This change requires a spare: register another hardware key, so that losing one does not lock you out.',
  passkey_none: 'Register a key first, under Sessions and permissions → My keys.',
  params_required: 'State the parameters themselves: the approver has to see them.',
  passkey_required: 'Confirm with a key you already have.',
  self_reset: 'Another person has to reset your keys.',
  fresh_authentication_required: 'This change requires a fresh sign-in. Sign in again and repeat the action.',
  self_approval: 'The author of a change cannot approve their own proposal.',
  already_approved: 'You have already approved this revision.',
  hash_mismatch: 'The hash does not match the revision: the content you reviewed has changed.',
  approval_required: 'The revision has no approval from someone other than its author.',
  release_in_progress: 'Another release is still in progress. Wait for it to finish or halt it.',
  stale_revision: 'The active revision has changed since you loaded the page. Refresh the view.',
  already_active: 'This revision is already active.',
  policy_invalid: 'The policy has errors and cannot be saved.',
  release_breaks_management: 'The revision removes access that has been declared essential for managing the system.',
  release_exceeds_limits: 'The revision gives rights that have been declared off limits.',
  release_not_rolling: 'The release is no longer in progress.',
  invalid_stages: 'Stages must be increasing percentages that end with 100.',
  precondition_required: 'The version of the document you are changing is missing.',
  precondition_failed: 'The document has changed in the meantime. Load it again.',
  idempotency_key_reused: 'The same request key was used for a different request.',
  request_in_progress: 'The same request is already being processed.',
  proof_missing: 'Proof of possession of the device key is missing.',
  proof_invalid: 'Proof of possession of the device key was not accepted.',
  proof_stale: 'Proof of possession of the device key is stale. Try again.',
  proof_replayed: 'The proof of possession has already been used. Try again.',
  proof_unavailable: 'This action requires a device key proof, which the console cannot produce in this environment.',
  no_demo_device: 'The demo holds no device key for this account.',
  device_not_verified: 'Break-glass access requires a registered device.',
  reason_required: 'Give a reason (at least ten characters).',
  mandatory_deny: 'A mandatory deny covers this request.',
  title_required: 'An incident must have a title.',
  unknown_action: 'Unknown containment action.',
  unknown_claim: 'This kind of evidence cannot be submitted.',
  self_review: 'A service owner cannot be its independent reviewer.',
  not_an_approver: 'Your role may not approve this operation.',
  amount_exceeds_limit: 'The amount is above the maximum this operation may move.',
  no_policy: 'No policy has been published in this environment.',
  body_malformed: 'The request is malformed.',
  body_required: 'The request is empty.',
  params_malformed: 'Parameters must be valid JSON.',
  invalid_invariant: 'An entry must have a service name and a valid principal.',
  anchor_unavailable: 'The independent checkpoint store is unavailable.',
  audit_unavailable: 'The decision could not be recorded, so no permit was issued.',
  state_inconsistent: 'The control plane was restored to a state older than the published one. No new access is issued until an operator reconciles the state.',
  credential_in_query: 'Credentials must not be sent in the request URL.',
}
export function errorText(code: string, fallback?: string): string {
  return errors[code] ?? fallback ?? code
}

/** Audit actions, for the trail and the timelines. */
const actions: Record<string, string> = {
  'decision.access': 'Service access decision',
  'decision.operation': 'Operation decision',
  'session.revoke': 'Session revoked',
  'subject.revoke': 'Subject revoked',
  'breakglass.open': 'Break-glass access',
  'delegation.create': 'New AI task',
  'delegation.child': 'AI agent subtask',
  'delegation.revoke': 'AI task revoked',
  'operation.approve': 'Operation approved',
  'policy.propose': 'Policy revision proposed',
  'policy.approve': 'Revision approved',
  'release.start': 'Release started',
  'release.advance': 'Release advanced to next stage',
  'release.complete': 'Release completed',
  'release.halt': 'Release halted',
  'release.refuse': 'Release refused',
  'bundle.issue': 'Policy bundle issued',
  'bundle.ack': 'Bundle acknowledged',
  'bundle.refuse': 'Signer refused the bundle',
  'instance.join': 'New instance',
  'instance.regressed': 'Instance reported an older state',
  'device.register': 'Device registered',
  'device.remove': 'Device removed',
  'evidence.submit': 'Evidence submitted',
  'evidence.sandbox': 'Workload isolation probe',
  'incident.open': 'Incident opened',
  'incident.contain': 'Containment action',
  'incident.close': 'Incident closed',
  'management.update': 'Management access changed',
  'control.reconcile': 'Reconciliation after recovery',
  'control.state_regressed': 'State older than published detected',
  'anomaly.finding': 'Unusual behaviour',
  'anomaly.incident': 'Incident opened for an anomaly',
  'bundle.foreign': 'Bundle from a foreign signer',
  'audit.gap': 'Gap in the event sequence',
  'flow.open': 'Flow opened',
  'flow.close': 'Flow closed',
  'flow.deny': 'Flow denied',
  'lease.lost': 'Lease lost',
  'sandbox.inactive': 'Isolation profile not active',
}
export const actionLabel = (s: string) => lookup(actions, s)

const containActions: Record<string, string> = {
  'freeze-service': 'Service frozen',
  'unfreeze-service': 'Service unfrozen',
  'end-sessions': 'Sessions ended',
}
export const containLabel = (s: string) => lookup(containActions, s)

const outcomes: Record<string, string> = { ok: 'Success', deny: 'Denied' }
export const outcomeLabel = (s: string) => lookup(outcomes, s)

const issueSeverities: Record<string, string> = { error: 'Error', warning: 'Warning', info: 'Note' }
export const issueSeverityLabel = (s: string) => lookup(issueSeverities, s)

const summaryKeys: Record<string, string> = {
  services: 'Services',
  workloads: 'Workloads',
  accessPolicies: 'Access rules',
  operationPolicies: 'Operation rules',
  routePolicies: 'Route rules',
  egressPolicies: 'Egress rules',
  mandatoryDenies: 'Mandatory denies',
  tests: 'Test cases passed',
}
export const summaryKeyLabel = (s: string) => lookup(summaryKeys, s)

/** "allow" / "deny:<reason>" as the simulation reports outcomes. */
export function simOutcomeLabel(s: string): string {
  if (s === 'allow') return 'allowed'
  if (s.startsWith('deny:')) return `denied — ${reasonLabel(s.slice(5)).toLowerCase()}`
  if (s === 'deny') return 'denied'
  return s
}

// The control plane reports why a release halted as an English sentence, not
// a code. The three shapes it produces are rendered here; anything else
// is shown as received.
export function haltReasonText(reason: string | undefined | null): string {
  if (!reason) return ''
  let m = /^halted by operator: (.*)$/s.exec(reason)
  if (m) return `Halted by operator: ${m[1]}`
  m = /^instance (\S+) rejected the bundle: (.*)$/s.exec(reason)
  if (m) return `Instance ${m[1]} rejected the bundle: ${reasonLabel(m[2])}`
  m = /^instance (\S+) stopped reporting after receiving the candidate$/.exec(reason)
  if (m) return `Instance ${m[1]} stopped reporting after receiving the candidate`
  return reasonLabel(reason)
}
