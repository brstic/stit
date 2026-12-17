import { describe, expect, it } from 'vitest'
import { completeSignIn, prepareSignIn, resolveEndpoint } from './oidc'
import { base64url, challengeOf, readClaims } from './pkce'

class MemoryStorage implements Storage {
  private m = new Map<string, string>()
  get length() {
    return this.m.size
  }
  clear() {
    this.m.clear()
  }
  getItem(k: string) {
    return this.m.get(k) ?? null
  }
  key(i: number) {
    return [...this.m.keys()][i] ?? null
  }
  removeItem(k: string) {
    this.m.delete(k)
  }
  setItem(k: string, v: string) {
    this.m.set(k, v)
  }
}

const origin = 'http://localhost:5173'
const cfg = { issuer: '/idp', clientId: 'stit-console' }
const discovery = { authorization_endpoint: 'http://127.0.0.1:8088/idp/authorize', token_endpoint: 'http://127.0.0.1:8088/idp/token' }

function jwt(claims: Record<string, unknown>): string {
  const enc = (v: unknown) => base64url(new TextEncoder().encode(JSON.stringify(v)))
  return `${enc({ alg: 'RS256' })}.${enc(claims)}.sig`
}

describe('PKCE', () => {
  it('derives the S256 challenge of RFC 7636 appendix B', async () => {
    expect(await challengeOf('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })

  it('reads claims of a token, including non-ASCII names, and survives garbage', () => {
    expect(readClaims(jwt({ sub: 'olga', name: 'Đorđe Šćepanović', exp: 5 }))).toMatchObject({ sub: 'olga', name: 'Đorđe Šćepanović', exp: 5 })
    expect(readClaims('not a token')).toBeNull()
    expect(readClaims('a.%%%.c')).toBeNull()
  })
})

describe('sign-in', () => {
  it('keeps only the path of discovered endpoints when the issuer is on this origin', () => {
    expect(resolveEndpoint(discovery.token_endpoint, '/idp', origin)).toBe('http://localhost:5173/idp/token')
    expect(resolveEndpoint('https://login.example/oauth/token', 'https://login.example', origin)).toBe('https://login.example/oauth/token')
  })

  it('asks for a code with PKCE, state and nonce, and exchanges it with the verifier', async () => {
    const storage = new MemoryStorage()
    const seen: { url: string; body?: string }[] = []
    let nonce = ''
    const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      seen.push({ url, body: init?.body ? String(init.body) : undefined })
      if (url.endsWith('/.well-known/openid-configuration')) return new Response(JSON.stringify(discovery))
      return new Response(JSON.stringify({ id_token: jwt({ sub: 'oto', nonce, exp: 99 }) }))
    }) as typeof fetch

    const url = new URL(await prepareSignIn(cfg, { origin, returnTo: '/politike/2', hint: 'oto', storage, fetch: fetchFn }))
    expect(url.origin + url.pathname).toBe('http://localhost:5173/idp/authorize')
    const q = url.searchParams
    expect(q.get('response_type')).toBe('code')
    expect(q.get('client_id')).toBe('stit-console')
    expect(q.get('redirect_uri')).toBe('http://localhost:5173/prijava/povratak')
    expect(q.get('code_challenge_method')).toBe('S256')
    expect(q.get('login_hint')).toBe('oto')
    expect(q.get('code_challenge')!.length).toBeGreaterThanOrEqual(43)
    nonce = q.get('nonce')!

    const result = await completeSignIn(cfg, new URLSearchParams({ code: 'c-1', state: q.get('state')! }), { origin, storage, fetch: fetchFn })
    expect(result.returnTo).toBe('/politike/2')
    expect(readClaims(result.idToken)?.sub).toBe('oto')
    const exchange = new URLSearchParams(seen[seen.length - 1]!.body)
    expect(seen[seen.length - 1]!.url).toBe('http://localhost:5173/idp/token')
    expect(exchange.get('grant_type')).toBe('authorization_code')
    expect(exchange.get('code')).toBe('c-1')
    expect(await challengeOf(exchange.get('code_verifier')!)).toBe(q.get('code_challenge'))
    // The pending request is single use.
    await expect(completeSignIn(cfg, new URLSearchParams({ code: 'c-1', state: q.get('state')! }), { origin, storage, fetch: fetchFn })).rejects.toThrow('no_pending_signin')
  })

  it('refuses an answer whose state or nonce does not match the request', async () => {
    const storage = new MemoryStorage()
    const fetchFn = (async (input: RequestInfo | URL) =>
      String(input).endsWith('openid-configuration') ? new Response(JSON.stringify(discovery)) : new Response(JSON.stringify({ id_token: jwt({ sub: 'oto', nonce: 'someone-elses' }) }))) as typeof fetch

    await prepareSignIn(cfg, { origin, returnTo: '/', storage, fetch: fetchFn })
    await expect(completeSignIn(cfg, new URLSearchParams({ code: 'c', state: 'forged' }), { origin, storage, fetch: fetchFn })).rejects.toThrow('state_mismatch')

    const url = new URL(await prepareSignIn(cfg, { origin, returnTo: '/', storage, fetch: fetchFn }))
    await expect(completeSignIn(cfg, new URLSearchParams({ code: 'c', state: url.searchParams.get('state')! }), { origin, storage, fetch: fetchFn })).rejects.toThrow('token_invalid')
  })
})
