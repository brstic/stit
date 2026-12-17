// PKCE (RFC 7636) with S256, and the small encodings OIDC needs.

export function base64url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function randomString(bytes = 32): string {
  const buf = new Uint8Array(bytes)
  crypto.getRandomValues(buf)
  return base64url(buf)
}

export async function challengeOf(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return base64url(new Uint8Array(digest))
}

export interface IdTokenClaims {
  sub?: string
  name?: string
  exp?: number
  iat?: number
  auth_time?: number
  nonce?: string
  aud?: string | string[]
  [k: string]: unknown
}

/**
 * Reads the claims of an ID token without verifying it. The console uses them
 * only to know when to ask for a new sign-in; the control plane verifies the
 * token on every request and is the only thing that trusts it.
 */
export function readClaims(jwt: string): IdTokenClaims | null {
  const part = jwt.split('.')[1]
  if (!part) return null
  try {
    const padded = part.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(part.length / 4) * 4, '=')
    const bin = atob(padded)
    const bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0))
    const v: unknown = JSON.parse(new TextDecoder().decode(bytes))
    return v && typeof v === 'object' ? (v as IdTokenClaims) : null
  } catch {
    return null
  }
}
