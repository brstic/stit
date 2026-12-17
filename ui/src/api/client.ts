// The one place the console talks HTTP to the control plane.
//
// It knows the rules of the administrative API (specification §8.2):
//   - failures carry a stable code, a status and a request id for the
//     investigation; the console shows the code, never guesses from the status;
//   - every change is sent with an Idempotency-Key, and a retry after a
//     transient failure repeats the same key so the change happens once;
//   - some changes need a fresh proof of possession of the user's device key
//     (Stit-Proof), bound to the bearer token and accepted exactly once;
//   - editable documents are written with If-Match / If-None-Match;
//   - credentials never travel in the query string.

export const PROOF_HEADER = 'Stit-Proof'
export const IDEMPOTENCY_HEADER = 'Idempotency-Key'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly requestId: string
  /** Seconds the server asked the client to wait, when it said so. */
  readonly retryAfter?: number
  /** Everything else the error envelope carried (issues, broken invariants, …). */
  readonly extra: Record<string, unknown>

  constructor(init: { status: number; code: string; message: string; requestId?: string; retryAfter?: number; extra?: Record<string, unknown> }) {
    super(init.message)
    this.name = 'ApiError'
    this.status = init.status
    this.code = init.code
    this.requestId = init.requestId ?? ''
    this.retryAfter = init.retryAfter
    this.extra = init.extra ?? {}
  }

  /** The sign-in itself is no longer good (as opposed to a missing proof). */
  get signedOut(): boolean {
    return this.status === 401 && SIGNED_OUT_CODES.has(this.code)
  }

  /** Nothing reached the server, or the server did not get to an answer. */
  get transient(): boolean {
    return this.status === 0 || this.status === 502 || this.status === 503 || this.status === 504
  }
}

const SIGNED_OUT_CODES = new Set(['authentication_required', 'token_rejected', 'subject_revoked'])

export interface ApiResponse<T> {
  data: T
  status: number
  requestId: string
  /** Version of an editable document, from its ETag. */
  version?: number
  /** The server answered from its record of an earlier, identical request. */
  replayed: boolean
}

export type Query = Record<string, string | number | boolean | null | undefined>

export interface RequestOptions {
  query?: Query
  body?: unknown
  /** Attach a proof of possession of the device key. */
  proof?: boolean
  /** Reuse a key across user-initiated retries of the same change; `false` sends none. */
  idempotencyKey?: string | false
  /** Version the write must find; `'create'` requires that nothing exists yet. */
  ifMatch?: number | 'create'
  signal?: AbortSignal
}

export interface ClientOptions {
  baseUrl?: string
  fetch?: typeof fetch
  token: () => string | null
  /** Makes a proof of possession bound to the token. Absent: such requests fail locally. */
  proof?: (token: string) => Promise<string>
  environment?: () => string | undefined
  newIdempotencyKey?: () => string
  onSignedOut?: (error: ApiError) => void
  /** Additional attempts after a transient failure (default 2). */
  retries?: number
  /** Base of the wait between attempts in ms (default 300). */
  retryDelayMs?: number
}

function randomKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID()
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

const CREDENTIAL_KEYS = /token|^grant$|^proof$|^authorization$/i

export function buildUrl(baseUrl: string, path: string, query?: Query): string {
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v === undefined || v === null || v === '') continue
    if (CREDENTIAL_KEYS.test(k)) {
      // The server refuses these too (credential_in_query); failing here keeps
      // a credential from ever reaching a URL, a log or the history.
      throw new ApiError({ status: 0, code: 'credential_in_query', message: `"${k}" must not be sent in the query string` })
    }
    params.set(k, String(v))
  }
  const qs = params.toString()
  return baseUrl.replace(/\/$/, '') + path + (qs ? `?${qs}` : '')
}

function parseRetryAfter(h: string | null): number | undefined {
  if (!h) return undefined
  const n = Number(h)
  return Number.isFinite(n) && n >= 0 ? n : undefined
}

async function toError(res: Response): Promise<ApiError> {
  const retryAfter = parseRetryAfter(res.headers.get('Retry-After'))
  const requestId = res.headers.get('Stit-Request-Id') ?? ''
  let parsed: unknown
  try {
    parsed = await res.json()
  } catch {
    parsed = undefined
  }
  const envelope = (parsed as { error?: Record<string, unknown> } | undefined)?.error
  if (envelope && typeof envelope === 'object' && typeof envelope.code === 'string') {
    const { code, message, status: _status, requestId: bodyId, ...extra } = envelope
    return new ApiError({
      status: res.status,
      code,
      message: typeof message === 'string' ? message : code,
      requestId: typeof bodyId === 'string' && bodyId ? bodyId : requestId,
      retryAfter,
      extra,
    })
  }
  // Not the API's envelope: a proxy, a gateway or something else in between.
  return new ApiError({ status: res.status, code: `http_${res.status}`, message: res.statusText || `HTTP ${res.status}`, requestId, retryAfter })
}

function parseVersion(etag: string | null): number | undefined {
  if (!etag) return undefined
  const n = Number(etag.replace(/^W\//, '').replace(/"/g, ''))
  return Number.isFinite(n) ? n : undefined
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms))

export class ApiClient {
  private readonly o: ClientOptions

  constructor(options: ClientOptions) {
    this.o = options
  }

  get<T>(path: string, query?: Query, signal?: AbortSignal): Promise<T> {
    return this.request<T>('GET', path, { query, signal }).then((r) => r.data)
  }

  post<T>(path: string, body?: unknown, options: Omit<RequestOptions, 'body'> = {}): Promise<T> {
    return this.request<T>('POST', path, { ...options, body: body ?? {} }).then((r) => r.data)
  }

  async request<T>(method: string, path: string, options: RequestOptions = {}): Promise<ApiResponse<T>> {
    const doFetch = this.o.fetch ?? fetch
    const mutation = method !== 'GET' && method !== 'HEAD'
    const env = this.o.environment?.()
    const url = buildUrl(this.o.baseUrl ?? '', path, { ...(env ? { environment: env } : {}), ...options.query })

    const key = mutation && options.idempotencyKey !== false ? (options.idempotencyKey ?? (this.o.newIdempotencyKey ?? randomKey)()) : undefined
    // A change may be repeated only when the server can recognise the repeat.
    const attempts = 1 + (mutation && !key ? 0 : (this.o.retries ?? 2))
    const body = mutation && options.body !== undefined ? JSON.stringify(options.body) : undefined

    let last: ApiError | undefined
    for (let attempt = 0; attempt < attempts; attempt++) {
      if (attempt > 0) {
        const wait = last?.retryAfter !== undefined ? Math.min(last.retryAfter * 1000, 5000) : (this.o.retryDelayMs ?? 300) * 2 ** (attempt - 1)
        await sleep(wait)
      }
      const token = this.o.token()
      const headers: Record<string, string> = { Accept: 'application/json' }
      if (token) headers.Authorization = `Bearer ${token}`
      if (body !== undefined) headers['Content-Type'] = 'application/json'
      if (key) headers[IDEMPOTENCY_HEADER] = key
      if (options.ifMatch === 'create') headers['If-None-Match'] = '*'
      else if (options.ifMatch !== undefined) headers['If-Match'] = `"${options.ifMatch}"`
      if (options.proof) {
        if (!this.o.proof || !token) {
          throw new ApiError({ status: 0, code: 'proof_unavailable', message: 'no device key is available to prove possession with' })
        }
        // A proof is accepted once: every attempt gets its own.
        headers[PROOF_HEADER] = await this.o.proof(token)
      }

      let res: Response
      try {
        res = await doFetch(url, { method, headers, body, signal: options.signal, cache: 'no-store', credentials: 'omit' })
      } catch (cause) {
        if ((cause as { name?: string } | undefined)?.name === 'AbortError') throw cause
        last = new ApiError({ status: 0, code: 'network', message: 'the control plane could not be reached' })
        continue
      }
      if (res.ok) {
        const data = res.status === 204 ? (undefined as T) : ((await res.json()) as T)
        return {
          data,
          status: res.status,
          requestId: res.headers.get('Stit-Request-Id') ?? '',
          version: parseVersion(res.headers.get('ETag')),
          replayed: res.headers.get('Stit-Idempotent-Replay') === 'true',
        }
      }
      const err = await toError(res)
      if (err.signedOut) this.o.onSignedOut?.(err)
      if (!err.transient) throw err
      last = err
    }
    throw last ?? new ApiError({ status: 0, code: 'network', message: 'the control plane could not be reached' })
  }
}
