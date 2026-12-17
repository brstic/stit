import { describe, expect, it, vi } from 'vitest'
import { ApiClient, ApiError, buildUrl, IDEMPOTENCY_HEADER, PROOF_HEADER, type ClientOptions } from './client'

interface Call {
  url: string
  method: string
  headers: Record<string, string>
  body?: string
}

type Reply = { status: number; body?: unknown; headers?: Record<string, string>; text?: string } | Error

/** A fetch that answers from a script and records what it was asked. */
function script(replies: Reply[]) {
  const calls: Call[] = []
  const fetchFn = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), method: init?.method ?? 'GET', headers: { ...(init?.headers as Record<string, string>) }, body: init?.body as string | undefined })
    const reply = replies[Math.min(calls.length - 1, replies.length - 1)]!
    if (reply instanceof Error) throw reply
    const payload = reply.text ?? (reply.body === undefined ? '' : JSON.stringify(reply.body))
    return new Response(payload === '' && reply.status === 204 ? null : payload, { status: reply.status, headers: reply.headers })
  }) as typeof fetch
  return { calls, fetchFn }
}

function client(replies: Reply[], extra: Partial<ClientOptions> = {}) {
  const s = script(replies)
  const c = new ApiClient({ fetch: s.fetchFn, token: () => 'tok-1', retryDelayMs: 0, ...extra })
  return { c, calls: s.calls }
}

const envelope = (code: string, status: number, more: Record<string, unknown> = {}) => ({
  status,
  body: { error: { code, message: `message of ${code}`, status, requestId: 'req-42', ...more } },
})

describe('requests', () => {
  it('sends the bearer token in a header and the environment in the query', async () => {
    const { c, calls } = client([{ status: 200, body: { ok: true } }], { environment: () => 'production' })
    await expect(c.get('/v1/overview')).resolves.toEqual({ ok: true })
    expect(calls[0]!.url).toBe('/v1/overview?environment=production')
    expect(calls[0]!.headers.Authorization).toBe('Bearer tok-1')
    expect(calls[0]!.url).not.toContain('tok-1')
  })

  it('refuses to put anything that looks like a credential into the query string', () => {
    expect(() => buildUrl('', '/v1/audit', { subjectToken: 'x' })).toThrowError(ApiError)
    expect(() => buildUrl('', '/v1/audit', { grant: 'x' })).toThrowError(/query string/)
    expect(() => buildUrl('', '/v1/audit', { proof: 'x' })).toThrowError(ApiError)
    expect(buildUrl('', '/v1/audit', { actor: 'oto', limit: 50, empty: '', none: undefined })).toBe('/v1/audit?actor=oto&limit=50')
  })

  it('escapes query values', () => {
    expect(buildUrl('http://h/', '/v1/exposure/x', { principal: 'group:dba', scenario: 'stolen-account' })).toBe(
      'http://h/v1/exposure/x?principal=group%3Adba&scenario=stolen-account',
    )
  })

  it('returns the version of an editable document from its ETag', async () => {
    const { c } = client([{ status: 200, body: { source: 'x' }, headers: { ETag: '"7"' } }])
    const r = await c.request('GET', '/v1/drafts/production')
    expect(r.version).toBe(7)
  })

  it('writes with If-Match, or If-None-Match when the document must not exist', async () => {
    const { c, calls } = client([{ status: 200, body: {} }])
    await c.request('PUT', '/v1/management', { body: { invariants: [] }, ifMatch: 3 })
    await c.request('PUT', '/v1/management', { body: { invariants: [] }, ifMatch: 'create' })
    expect(calls[0]!.headers['If-Match']).toBe('"3"')
    expect(calls[0]!.headers['If-None-Match']).toBeUndefined()
    expect(calls[1]!.headers['If-None-Match']).toBe('*')
    expect(calls[1]!.headers['If-Match']).toBeUndefined()
  })
})

describe('error envelope', () => {
  it('turns the envelope into an ApiError with code, status, request id and extras', async () => {
    const issues = [{ severity: 'error', code: 'missing_field', ref: 'Service/x', message: 'owner is required' }]
    const { c } = client([envelope('policy_invalid', 422, { issues })])
    const err = await c.post('/v1/policies', { source: '' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    const e = err as ApiError
    expect(e.code).toBe('policy_invalid')
    expect(e.status).toBe(422)
    expect(e.requestId).toBe('req-42')
    expect(e.message).toBe('message of policy_invalid')
    expect(e.extra).toEqual({ issues })
  })

  it('reads Retry-After of a refused request', async () => {
    const { c } = client([{ ...envelope('budget_exhausted', 429), headers: { 'Retry-After': '17' } }])
    const e = (await c.post('/v1/sessions', {}).catch((x: unknown) => x)) as ApiError
    expect(e.code).toBe('budget_exhausted')
    expect(e.retryAfter).toBe(17)
  })

  it('does not invent a code when the answer is not the API envelope', async () => {
    const { c } = client([{ status: 404, text: '<html>not here</html>', headers: { 'Stit-Request-Id': 'hdr-1' } }])
    const e = (await c.get('/v1/nope').catch((x: unknown) => x)) as ApiError
    expect(e.code).toBe('http_404')
    expect(e.status).toBe(404)
    expect(e.requestId).toBe('hdr-1')
  })

  it('reports an unreachable control plane as a network failure after retrying', async () => {
    const { c, calls } = client([new TypeError('failed to fetch')])
    const e = (await c.get('/v1/overview').catch((x: unknown) => x)) as ApiError
    expect(e.code).toBe('network')
    expect(e.status).toBe(0)
    expect(e.transient).toBe(true)
    expect(calls).toHaveLength(3)
  })

  it('does not retry a definite refusal', async () => {
    const { c, calls } = client([envelope('forbidden', 403)])
    await expect(c.get('/v1/audit')).rejects.toMatchObject({ code: 'forbidden' })
    expect(calls).toHaveLength(1)
  })

  it('lets an aborted request stay aborted', async () => {
    const abort = Object.assign(new Error('aborted'), { name: 'AbortError' })
    const { c, calls } = client([abort])
    await expect(c.get('/v1/overview')).rejects.toBe(abort)
    expect(calls).toHaveLength(1)
  })

  it('ends the session only when the sign-in itself is refused', async () => {
    const onSignedOut = vi.fn()
    const a = client([envelope('proof_stale', 401)], { onSignedOut, proof: async () => 'p' })
    await expect(a.c.post('/v1/break-glass', {}, { proof: true })).rejects.toMatchObject({ code: 'proof_stale', signedOut: false })
    expect(onSignedOut).not.toHaveBeenCalled()

    const b = client([envelope('token_rejected', 401)], { onSignedOut })
    await expect(b.c.get('/v1/me')).rejects.toMatchObject({ code: 'token_rejected', signedOut: true })
    expect(onSignedOut).toHaveBeenCalledOnce()

    const r = client([envelope('subject_revoked', 401)], { onSignedOut })
    await expect(r.c.get('/v1/me')).rejects.toMatchObject({ signedOut: true })
    expect(onSignedOut).toHaveBeenCalledTimes(2)
  })
})

describe('idempotency key', () => {
  it('accompanies every change and no read', async () => {
    const { c, calls } = client([{ status: 200, body: {} }], { newIdempotencyKey: () => 'key-1' })
    await c.get('/v1/sessions')
    await c.post('/v1/incidents', { title: 't' })
    await c.request('PUT', '/v1/management', { body: {}, ifMatch: 1 })
    expect(calls[0]!.headers[IDEMPOTENCY_HEADER]).toBeUndefined()
    expect(calls[1]!.headers[IDEMPOTENCY_HEADER]).toBe('key-1')
    expect(calls[2]!.headers[IDEMPOTENCY_HEADER]).toBe('key-1')
  })

  it('is new for every change', async () => {
    const { c, calls } = client([{ status: 201, body: {} }])
    await c.post('/v1/incidents', { title: 'a' })
    await c.post('/v1/incidents', { title: 'a' })
    const [k1, k2] = [calls[0]!.headers[IDEMPOTENCY_HEADER], calls[1]!.headers[IDEMPOTENCY_HEADER]]
    expect(k1).toBeTruthy()
    expect(k2).toBeTruthy()
    expect(k1).not.toBe(k2)
  })

  it('is repeated unchanged when a transient failure is retried, so the change happens once', async () => {
    const { c, calls } = client([new TypeError('reset'), envelope('control_unavailable', 503), { status: 201, body: { id: 'inc-1' } }])
    await expect(c.post('/v1/incidents', { title: 't' })).resolves.toEqual({ id: 'inc-1' })
    expect(calls).toHaveLength(3)
    const keys = new Set(calls.map((x) => x.headers[IDEMPOTENCY_HEADER]))
    expect(keys.size).toBe(1)
    expect(new Set(calls.map((x) => x.body)).size).toBe(1)
  })

  it('uses the key the caller keeps for a user-initiated retry', async () => {
    const { c, calls } = client([{ status: 202, body: {} }])
    await c.post('/v1/releases', { revision: 2 }, { idempotencyKey: 'release-of-2' })
    expect(calls[0]!.headers[IDEMPOTENCY_HEADER]).toBe('release-of-2')
  })

  it('does not retry a change that carries no key', async () => {
    const { c, calls } = client([new TypeError('reset')])
    await expect(c.post('/v1/simulations', {}, { idempotencyKey: false })).rejects.toMatchObject({ code: 'network' })
    expect(calls).toHaveLength(1)
    expect(calls[0]!.headers[IDEMPOTENCY_HEADER]).toBeUndefined()
  })

  it('tells when the server answered from its record of the first attempt', async () => {
    const { c } = client([{ status: 201, body: { id: 'inc-1' }, headers: { 'Stit-Idempotent-Replay': 'true' } }])
    const r = await c.request('POST', '/v1/incidents', { body: { title: 't' } })
    expect(r.replayed).toBe(true)
  })
})

describe('proof of possession', () => {
  it('is made for the current token and sent in Stit-Proof', async () => {
    const proof = vi.fn(async (token: string) => `proof-for-${token}`)
    const { c, calls } = client([{ status: 201, body: {} }], { proof })
    await c.post('/v1/break-glass', { service: 'admin-ssh' }, { proof: true })
    expect(proof).toHaveBeenCalledWith('tok-1')
    expect(calls[0]!.headers[PROOF_HEADER]).toBe('proof-for-tok-1')
  })

  it('is not sent unless the call asks for it', async () => {
    const proof = vi.fn(async () => 'p')
    const { c, calls } = client([{ status: 200, body: {} }], { proof })
    await c.post('/v1/incidents', { title: 't' })
    expect(proof).not.toHaveBeenCalled()
    expect(calls[0]!.headers[PROOF_HEADER]).toBeUndefined()
  })

  it('is made again for every attempt, because a proof is accepted once', async () => {
    let n = 0
    const { c, calls } = client([envelope('replay_store_unavailable', 503), { status: 201, body: {} }], { proof: async () => `proof-${++n}` })
    await c.post('/v1/break-glass', {}, { proof: true })
    expect(calls.map((x) => x.headers[PROOF_HEADER])).toEqual(['proof-1', 'proof-2'])
    expect(calls[0]!.headers[IDEMPOTENCY_HEADER]).toBe(calls[1]!.headers[IDEMPOTENCY_HEADER])
  })

  it('fails before anything is sent when no device key is available', async () => {
    const { c, calls } = client([{ status: 201, body: {} }])
    await expect(c.post('/v1/break-glass', {}, { proof: true })).rejects.toMatchObject({ code: 'proof_unavailable', status: 0 })
    expect(calls).toHaveLength(0)
  })
})
