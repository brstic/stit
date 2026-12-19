// Authorization Code flow with PKCE against the organisation's identity
// provider. In the demo that is the development provider served next to the
// API; the flow is the same one a production provider is asked for.

import { challengeOf, randomString, readClaims } from './pkce'

export interface OidcConfig {
  /** Issuer URL. A path ("/idp") means: on this origin. */
  issuer: string
  clientId: string
}

interface Discovery {
  authorization_endpoint: string
  token_endpoint: string
}

export interface PendingSignIn {
  state: string
  nonce: string
  verifier: string
  redirectUri: string
  returnTo: string
  hint?: string
}

const PENDING_KEY = 'stit.signin'

/**
 * Resolves an endpoint from discovery. With a same-origin issuer only the
 * path is kept, so that a development proxy in front of the provider works.
 */
export function resolveEndpoint(endpoint: string, issuer: string, origin: string): string {
  if (!issuer.startsWith('/')) return endpoint
  const u = new URL(endpoint, origin)
  return origin + u.pathname + u.search
}

async function discover(cfg: OidcConfig, origin: string, doFetch: typeof fetch): Promise<Discovery> {
  const base = cfg.issuer.startsWith('/') ? origin + cfg.issuer : cfg.issuer
  const res = await doFetch(base.replace(/\/$/, '') + '/.well-known/openid-configuration', { cache: 'no-store' })
  if (!res.ok) throw new Error('discovery_failed')
  const doc = (await res.json()) as Partial<Discovery>
  if (!doc.authorization_endpoint || !doc.token_endpoint) throw new Error('discovery_failed')
  return {
    authorization_endpoint: resolveEndpoint(doc.authorization_endpoint, cfg.issuer, origin),
    token_endpoint: resolveEndpoint(doc.token_endpoint, cfg.issuer, origin),
  }
}

export function redirectUriOf(origin: string): string {
  return origin + '/sign-in/callback'
}

/** Builds the authorization request and remembers what the answer must match. */
export async function prepareSignIn(
  cfg: OidcConfig,
  opts: { origin: string; returnTo: string; hint?: string; storage: Storage; fetch?: typeof fetch },
): Promise<string> {
  const doc = await discover(cfg, opts.origin, opts.fetch ?? fetch)
  const pending: PendingSignIn = {
    state: randomString(16),
    nonce: randomString(16),
    verifier: randomString(48),
    redirectUri: redirectUriOf(opts.origin),
    returnTo: opts.returnTo,
    hint: opts.hint,
  }
  opts.storage.setItem(PENDING_KEY, JSON.stringify(pending))
  const q = new URLSearchParams({
    response_type: 'code',
    client_id: cfg.clientId,
    redirect_uri: pending.redirectUri,
    scope: 'openid profile',
    state: pending.state,
    nonce: pending.nonce,
    code_challenge: await challengeOf(pending.verifier),
    code_challenge_method: 'S256',
  })
  if (opts.hint) q.set('login_hint', opts.hint)
  return doc.authorization_endpoint + (doc.authorization_endpoint.includes('?') ? '&' : '?') + q.toString()
}

export interface SignInResult {
  idToken: string
  returnTo: string
}

/** Exchanges the code of the callback for an ID token. */
export async function completeSignIn(
  cfg: OidcConfig,
  params: URLSearchParams,
  opts: { origin: string; storage: Storage; fetch?: typeof fetch },
): Promise<SignInResult> {
  const raw = opts.storage.getItem(PENDING_KEY)
  opts.storage.removeItem(PENDING_KEY)
  if (!raw) throw new Error('no_pending_signin')
  const pending = JSON.parse(raw) as PendingSignIn
  if (params.get('error')) throw new Error('provider_refused')
  const code = params.get('code')
  // The state ties the answer to the request this browser made.
  if (!code || params.get('state') !== pending.state) throw new Error('state_mismatch')
  const doFetch = opts.fetch ?? fetch
  const doc = await discover(cfg, opts.origin, doFetch)
  const res = await doFetch(doc.token_endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: pending.verifier,
      client_id: cfg.clientId,
      redirect_uri: pending.redirectUri,
    }),
    cache: 'no-store',
  })
  if (!res.ok) throw new Error('code_rejected')
  const body = (await res.json()) as { id_token?: string }
  const claims = body.id_token ? readClaims(body.id_token) : null
  if (!body.id_token || !claims || claims.nonce !== pending.nonce) throw new Error('token_invalid')
  return { idToken: body.id_token, returnTo: pending.returnTo }
}
