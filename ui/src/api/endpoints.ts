// Every call the console makes, by name. One function per route of the
// administrative API; a route that does not exist has no function here.

import type { ApiClient, ApiResponse, Query } from './client'
import type * as T from './types'

export interface AuditFilter {
  action?: string
  actionPrefix?: string
  actor?: string
  resource?: string
  outcome?: string
  source?: string
  from?: string
  to?: string
  order?: 'asc' | 'desc'
  limit?: number
  before?: number
  after?: number
}

export interface ReleaseRequest {
  revision: number
  hash: string
  expectedStable?: number
  stages?: number[]
  rollbackOf?: number
  note?: string
}

export interface EvidenceRequest {
  subject: string
  claim: string
  passed: boolean
  reference?: string
  detail?: string
  validDays?: number
}

export interface OperationApprovalRequest {
  workload: string
  resource: { type: string; id: string }
  params?: unknown
  amount: number
  intent: string
  requester: string
}

const enc = encodeURIComponent

export function createEndpoints(c: ApiClient) {
  return {
    me: () => c.get<T.Me>('/v1/me'),
    passkeys: {
      list: () => c.get<T.PasskeyList>('/v1/passkeys'),
      remove: (id: string) => c.request<{ removed: string }>('DELETE', `/v1/passkeys/${enc(id)}`).then((r) => r.data),
      reset: (subject: string, reason: string) => c.post<{ subject: string; removed: number }>(`/v1/subjects/${enc(subject)}/passkeys/reset`, { reason }),
      beginRegistration: () => c.post<Record<string, any>>('/v1/passkeys/register/begin', {}, { idempotencyKey: false }),
      finishRegistration: (body: Record<string, any>) => c.post<unknown>('/v1/passkeys/register/finish', body, { idempotencyKey: false }),
      beginStepUp: () => c.post<Record<string, any>>('/v1/passkeys/stepup/begin', {}, { idempotencyKey: false }),
      finishStepUp: (body: Record<string, any>) => c.post<{ validUntil: string }>('/v1/passkeys/stepup/finish', body, { idempotencyKey: false }),
    },
    overview: () => c.get<T.Overview>('/v1/overview'),
    services: (q: { site?: string; cursor?: string; limit?: number } = {}) => c.get<T.ServiceList>('/v1/services', { limit: 200, ...q }),
    exposure: (service: string, q: { revision?: number; scenario?: string; principal?: string } = {}) =>
      c.get<T.ExposureReport>(`/v1/exposure/${enc(service)}`, q as Query),

    revisions: () => c.get<{ environment: string; revisions: T.Revision[] }>('/v1/policies'),
    revision: (n: number) => c.get<T.Revision>(`/v1/policies/${n}`),
    validate: (source: string) => c.post<T.ValidationResult>('/v1/policies/validate', { source }, { idempotencyKey: false }),
    propose: (source: string, summary: string, idempotencyKey?: string) =>
      c.post<T.CreatedRevision>('/v1/policies', { source, summary }, { idempotencyKey }),
    approve: (n: number, body: { hash: string; comment: string; signature?: string }) => c.post<T.Revision>(`/v1/policies/${n}/approvals`, body),
    simulate: (body: { revision?: number; source?: string; sinceMinutes?: number }) =>
      c.post<T.Simulation>('/v1/simulations', body, { idempotencyKey: false }),

    draft: (environment: string): Promise<ApiResponse<T.Draft>> => c.request<T.Draft>('GET', `/v1/drafts/${enc(environment)}`),
    saveDraft: (environment: string, source: string, version: number | 'create') =>
      c.request<{ environment: string; version: number }>('PUT', `/v1/drafts/${enc(environment)}`, { body: { source }, ifMatch: version }),
    management: () => c.get<T.Management>('/v1/management'),
    saveManagement: (invariants: T.Invariant[], limits: T.Limit[], version: number | 'create') =>
      c.request<{ environment: string; version: number }>('PUT', '/v1/management', { body: { invariants, limits }, ifMatch: version }),

    releases: () => c.get<T.ReleaseList>('/v1/releases'),
    release: (id: string) => c.get<T.ReleaseView>(`/v1/releases/${enc(id)}`),
    startRelease: (body: ReleaseRequest, idempotencyKey?: string) => c.post<T.Release>('/v1/releases', body, { idempotencyKey }),
    haltRelease: (id: string, reason: string) => c.post<T.Release>(`/v1/releases/${enc(id)}/halt`, { reason }),

    sessions: (state?: string) => c.get<{ environment: string; sessions: T.Session[] }>('/v1/sessions', { state }),
    revokeSession: (id: string, reason: string, incident?: string) =>
      c.post<T.RevocationAccepted>(`/v1/sessions/${enc(id)}/revoke`, { reason, incident: incident ?? '' }),
    revokeSubject: (subject: string, reason: string, incident?: string) =>
      c.post<T.RevocationAccepted>(`/v1/subjects/${enc(subject)}/revoke`, { reason, incident: incident ?? '' }),
    revocations: (epoch?: number) => c.get<T.RevocationStatus>('/v1/revocations', { epoch }),
    recovery: () => c.get<T.RecoveryState>('/v1/recovery'),
    reconcile: (reason: string, incident?: string) => c.post<T.RevocationAccepted>('/v1/recovery/reconcile', { reason, incident: incident ?? '' }),
    breakGlass: (body: { service: string; reason: string; minutes: number; incident?: string }) =>
      c.post<T.BreakGlassResult>('/v1/break-glass', body, { proof: true }),

    delegations: () => c.get<{ environment: string; delegations: T.Delegation[] }>('/v1/delegations'),
    revokeDelegation: (id: string, reason: string, incident?: string) =>
      c.post<{ delegation: string; ended: string[]; epoch: number }>(`/v1/delegations/${enc(id)}/revoke`, { reason, incident: incident ?? '' }),
    approveOperation: (name: string, body: OperationApprovalRequest) =>
      c.post<T.OperationApproval | T.ApprovalRequest>(`/v1/operations/${enc(name)}/approvals`, body, { proof: true }),
    operationApproval: (id: string) => c.get<T.ApprovalRequest>(`/v1/operation-approvals/${enc(id)}`),

    devices: () => c.get<{ devices: T.Device[] }>('/v1/devices'),
    instances: () => c.get<T.InstanceList>('/v1/instances'),
    findings: () => c.get<{ environment: string; findings: T.Finding[] }>('/v1/findings'),
    evidence: () => c.get<{ environment: string; evidence: T.Evidence[] }>('/v1/evidence'),
    submitEvidence: (body: EvidenceRequest) => c.post<T.Evidence>('/v1/evidence', body),

    incidents: () => c.get<{ environment: string; incidents: T.Incident[] }>('/v1/incidents'),
    incident: (id: string) => c.get<T.IncidentDetail>(`/v1/incidents/${enc(id)}`),
    openIncident: (body: { title: string; service?: string; severity: string }, idempotencyKey?: string) =>
      c.post<T.Incident>('/v1/incidents', body, { idempotencyKey }),
    contain: (id: string, body: { action: 'freeze-service' | 'end-sessions' | 'unfreeze-service'; service?: string; reason: string }) =>
      c.post<T.ContainResult>(`/v1/incidents/${enc(id)}/contain`, body),
    closeIncident: (id: string, body: { summary: string; recovered: string[] }) => c.post<T.Incident>(`/v1/incidents/${enc(id)}/close`, body),

    audit: (f: AuditFilter = {}) => c.get<T.AuditPage>('/v1/audit', f as Query),
    verifyAudit: () => c.get<T.AuditVerification>('/v1/audit/verify'),
    checkpointAudit: () => c.post<{ checkpoint: T.Checkpoint }>('/v1/audit/checkpoint', {}),
  }
}

export type Endpoints = ReturnType<typeof createEndpoints>
