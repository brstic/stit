// Who is signed in, and how the console gets a proof of their device key.

import { computed, reactive, readonly } from 'vue'
import { ApiClient, ApiError } from '@/api/client'
import { createEndpoints } from '@/api/endpoints'
import type { Me } from '@/api/types'
import { completeSignIn, prepareSignIn, type OidcConfig } from './oidc'
import { readClaims } from './pkce'

export interface DemoUser {
  subject: string
  name: string
  groups: string[]
  roles: string[]
  stitRoles: string[]
  strongAuth: boolean
}

interface DemoConfig {
  demo: boolean
  tenant: string
  oidc: OidcConfig
  proof?: string
  approvalSigning?: string
}

// The token lives for the tab: it survives a reload, not a closed window.
const TOKEN_KEY = 'stit.token'

interface State {
  ready: boolean
  config: DemoConfig | null
  configError: boolean
  token: string | null
  expiresAt: number
  me: Me | null
  environment: string
  /** Why the last session ended, for the sign-in screen. */
  ended: '' | 'expired' | 'revoked' | 'rejected'
}

const state = reactive<State>({ ready: false, config: null, configError: false, token: null, expiresAt: 0, me: null, environment: 'production', ended: '' })

let expiryTimer: ReturnType<typeof setTimeout> | undefined

function setToken(token: string | null) {
  state.token = token
  if (expiryTimer) clearTimeout(expiryTimer)
  if (!token) {
    state.expiresAt = 0
    sessionStorage.removeItem(TOKEN_KEY)
    return
  }
  sessionStorage.setItem(TOKEN_KEY, token)
  state.expiresAt = (readClaims(token)?.exp ?? 0) * 1000
  const left = state.expiresAt - Date.now()
  if (state.expiresAt && left > 0) {
    expiryTimer = setTimeout(() => endSession('expired'), Math.min(left, 2 ** 31 - 1))
  }
}

function endSession(why: State['ended']) {
  setToken(null)
  state.me = null
  state.ended = why
}

async function demoProof(token: string): Promise<string> {
  const path = state.config?.proof
  if (!path) throw new ApiError({ status: 0, code: 'proof_unavailable', message: 'no device key is available to prove possession with' })
  const res = await fetch(path, { method: 'POST', headers: { Authorization: `Bearer ${token}` }, cache: 'no-store' })
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string; requestId?: string } }
    throw new ApiError({ status: res.status, code: body.error?.code ?? 'proof_unavailable', message: body.error?.message ?? 'the proof could not be made', requestId: body.error?.requestId })
  }
  return ((await res.json()) as { proof: string }).proof
}

export const client = new ApiClient({
  token: () => state.token,
  environment: () => state.environment,
  proof: demoProof,
  onSignedOut: (e) => endSession(e.code === 'subject_revoked' ? 'revoked' : 'rejected'),
})

export const api = createEndpoints(client)

async function loadMe() {
  const me = await api.me()
  state.me = me
  state.environment = me.environment || 'production'
}

export const session = {
  state: readonly(state) as Readonly<State>,

  isSignedIn: computed(() => !!state.token && !!state.me),
  isDemo: computed(() => !!state.config?.demo),
  roles: computed(() => state.me?.stitRoles ?? []),

  hasRole(...roles: string[]): boolean {
    const mine = state.me?.stitRoles ?? []
    return roles.some((r) => mine.includes(r))
  },

  /** Loads the sign-in configuration and resumes the session of this tab. */
  async init(): Promise<void> {
    try {
      const res = await fetch('/demo/config', { cache: 'no-store' })
      if (res.ok) state.config = (await res.json()) as DemoConfig
      else state.configError = true
    } catch {
      state.configError = true
    }
    const stored = sessionStorage.getItem(TOKEN_KEY)
    if (stored && (readClaims(stored)?.exp ?? 0) * 1000 > Date.now()) {
      setToken(stored)
      try {
        await loadMe()
      } catch {
        if (state.token) endSession('rejected')
      }
    }
    state.ready = true
  },

  async demoUsers(): Promise<DemoUser[]> {
    const res = await fetch('/demo/users', { cache: 'no-store' })
    if (!res.ok) throw new Error('users_unavailable')
    return ((await res.json()) as { users: DemoUser[] }).users
  },

  /** Leaves for the identity provider. `hint` picks the account in the demo. */
  async beginSignIn(returnTo: string, hint?: string): Promise<void> {
    if (!state.config) throw new Error('not_configured')
    const url = await prepareSignIn(state.config.oidc, { origin: location.origin, returnTo, hint, storage: sessionStorage })
    location.assign(url)
  },

  /** Signs the same person in again, for changes that need a fresh sign-in. */
  async reauthenticate(returnTo: string): Promise<void> {
    await this.beginSignIn(returnTo, state.me?.subject)
  },

  async finishSignIn(params: URLSearchParams): Promise<string> {
    if (!state.config) throw new Error('not_configured')
    const r = await completeSignIn(state.config.oidc, params, { origin: location.origin, storage: sessionStorage })
    setToken(r.idToken)
    state.ended = ''
    try {
      await loadMe()
    } catch (e) {
      setToken(null)
      throw e
    }
    return r.returnTo
  },

  signOut() {
    setToken(null)
    state.me = null
    state.ended = ''
  },

  /** Signature of the reviewer's key over the approved hash (demo only). */
  async approvalSignature(hash: string): Promise<string | undefined> {
    const path = state.config?.approvalSigning
    if (!path || !state.token) return undefined
    const res = await fetch(path, {
      method: 'POST',
      headers: { Authorization: `Bearer ${state.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ environment: state.environment, hash }),
      cache: 'no-store',
    })
    if (!res.ok) return undefined
    return ((await res.json()) as { signature: string }).signature
  },
}

export const ROLE = {
  owner: 'service-owner',
  reviewer: 'security-reviewer',
  operator: 'operator',
  auditor: 'auditor',
  breakGlass: 'break-glass',
} as const

export const ADMIN_ROLES: string[] = [ROLE.owner, ROLE.reviewer, ROLE.operator, ROLE.auditor]
export const AUDIT_ROLES: string[] = [ROLE.auditor, ROLE.reviewer, ROLE.operator]
