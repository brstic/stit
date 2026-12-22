// The browser side of STIT's WebAuthn ceremony (POST /v1/passkeys/...): the
// server's options carry binary values as base64url; the browser API wants
// ArrayBuffers, and the answer goes back as base64url again.

export function fromB64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

export function toB64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type Json = Record<string, any>

/** navigator.credentials.create options from the server's registration options. */
export function creationOptions(server: Json): CredentialCreationOptions {
  const pk = { ...(server.publicKey as Json) }
  pk.challenge = fromB64url(pk.challenge)
  pk.user = { ...pk.user, id: fromB64url(pk.user.id) }
  pk.excludeCredentials = (pk.excludeCredentials ?? []).map((c: Json) => ({ ...c, id: fromB64url(c.id) }))
  return { publicKey: pk as PublicKeyCredentialCreationOptions }
}

/** navigator.credentials.get options from the server's assertion options. */
export function requestOptions(server: Json): CredentialRequestOptions {
  const pk = { ...(server.publicKey as Json) }
  pk.challenge = fromB64url(pk.challenge)
  pk.allowCredentials = (pk.allowCredentials ?? []).map((c: Json) => ({ ...c, id: fromB64url(c.id) }))
  return { publicKey: pk as PublicKeyCredentialRequestOptions }
}

/** The JSON the server reads from a created credential. */
export function attestationJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response: { clientDataJSON: toB64url(r.clientDataJSON), attestationObject: toB64url(r.attestationObject) },
  }
}

/** The JSON the server reads from an assertion. */
export function assertionJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: toB64url(r.clientDataJSON),
      authenticatorData: toB64url(r.authenticatorData),
      signature: toB64url(r.signature),
      userHandle: r.userHandle ? toB64url(r.userHandle) : undefined,
    },
  }
}

export interface PasskeyApi {
  beginRegistration(): Promise<Json>
  finishRegistration(body: Json): Promise<unknown>
  beginStepUp(): Promise<Json>
  finishStepUp(body: Json): Promise<{ validUntil: string }>
}

/** How many hardware keys a person should hold, whatever the server demands. */
export const SPARE_KEYS = 2

async function register(api: PasskeyApi, credentials: CredentialsContainer): Promise<void> {
  const created = (await credentials.create(creationOptions(await api.beginRegistration()))) as PublicKeyCredential | null
  if (!created) throw new Error('passkey_cancelled')
  await api.finishRegistration(attestationJSON(created))
}

/** Registers one more key; whoever has one already confirms with it first. */
export async function addKey(api: PasskeyApi, hasKeys: boolean, credentials: CredentialsContainer = navigator.credentials): Promise<void> {
  if (hasKeys) await stepUp(api, credentials)
  await register(api, credentials)
}

/**
 * Confirms this sign-in with a passkey. A person without one registers it
 * first (the server allows that only right after a fresh sign-in). The key
 * named in `except` is not asked for: it is the one about to be removed.
 */
export async function stepUp(api: PasskeyApi, credentials: CredentialsContainer = navigator.credentials, except?: string): Promise<{ validUntil: string }> {
  let options: Json
  try {
    options = await api.beginStepUp()
  } catch (e: any) {
    if (e?.code !== 'passkey_none') throw e
    await register(api, credentials)
    options = await api.beginStepUp()
  }
  if (except) {
    const pk = options.publicKey as Json
    options = { ...options, publicKey: { ...pk, allowCredentials: (pk.allowCredentials ?? []).filter((c: Json) => c.id !== except) } }
  }
  const got = (await credentials.get(requestOptions(options))) as PublicKeyCredential | null
  if (!got) throw new Error('passkey_cancelled')
  return api.finishStepUp(assertionJSON(got))
}
