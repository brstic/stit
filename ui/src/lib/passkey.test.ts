import { describe, expect, it, vi } from 'vitest'
import { addKey, fromB64url, stepUp, toB64url } from './passkey'

const buf = (...b: number[]) => new Uint8Array(b).buffer

describe('passkey ceremony', () => {
  it('round-trips base64url', () => {
    expect(toB64url(fromB64url('_-8A'))).toBe('_-8A')
    expect(toB64url(buf(251, 255))).toBe('-_8')
  })

  it('registers a first passkey, then steps up, converting binary values both ways', async () => {
    const calls: string[] = []
    const err = Object.assign(new Error('none'), { code: 'passkey_none' })
    let stepBegun = 0
    const api = {
      beginStepUp: vi.fn(async () => {
        calls.push('beginStepUp')
        if (stepBegun++ === 0) throw err
        return { publicKey: { challenge: 'AQI', allowCredentials: [{ type: 'public-key', id: 'BAU' }] } }
      }),
      beginRegistration: vi.fn(async () => {
        calls.push('beginRegistration')
        return { publicKey: { challenge: 'AQI', user: { id: 'Bw', name: 'pera' }, excludeCredentials: [] } }
      }),
      finishRegistration: vi.fn(async (b: any) => {
        calls.push('finishRegistration')
        expect(b.response.attestationObject).toBe('CQ')
      }),
      finishStepUp: vi.fn(async (b: any) => {
        calls.push('finishStepUp')
        expect(b.response.signature).toBe('Cg')
        return { validUntil: 'later' }
      }),
    }
    const credentials = {
      create: vi.fn(async (o: any) => {
        expect(new Uint8Array(o.publicKey.challenge)).toEqual(new Uint8Array([1, 2]))
        expect(new Uint8Array(o.publicKey.user.id)).toEqual(new Uint8Array([7]))
        return { id: 'c', rawId: buf(3), type: 'public-key', response: { clientDataJSON: buf(8), attestationObject: buf(9) } }
      }),
      get: vi.fn(async (o: any) => {
        expect(new Uint8Array(o.publicKey.allowCredentials[0].id)).toEqual(new Uint8Array([4, 5]))
        return { id: 'c', rawId: buf(3), type: 'public-key', response: { clientDataJSON: buf(8), authenticatorData: buf(11), signature: buf(10), userHandle: null } }
      }),
    } as unknown as CredentialsContainer
    await expect(stepUp(api, credentials)).resolves.toEqual({ validUntil: 'later' })
    expect(calls).toEqual(['beginStepUp', 'beginRegistration', 'finishRegistration', 'beginStepUp', 'finishStepUp'])
  })

  it('adds a further key after confirming with one, and never asks for the key being removed', async () => {
    const calls: string[] = []
    const step = <T>(name: string, value: T) => async () => (calls.push(name), value)
    const api = {
      beginStepUp: step('beginStepUp', { publicKey: { challenge: 'AQI', allowCredentials: [{ id: 'BAU' }, { id: 'Bgc' }] } }),
      finishStepUp: step('finishStepUp', { validUntil: 'later' }),
      beginRegistration: step('beginRegistration', { publicKey: { challenge: 'AQI', user: { id: 'Bw' } } }),
      finishRegistration: step('finishRegistration', {}),
    } as any
    const asked: number[] = []
    const response = { clientDataJSON: buf(8), attestationObject: buf(9), authenticatorData: buf(11), signature: buf(10), userHandle: null }
    const credentials = {
      create: async () => ({ id: 'c', rawId: buf(3), type: 'public-key', response }),
      get: async (o: any) => (asked.push(o.publicKey.allowCredentials.length), { id: 'c', rawId: buf(3), type: 'public-key', response }),
    } as any
    await addKey(api, false, credentials)
    expect(calls.splice(0)).toEqual(['beginRegistration', 'finishRegistration'])
    await addKey(api, true, credentials)
    expect(calls).toEqual(['beginStepUp', 'finishStepUp', 'beginRegistration', 'finishRegistration'])
    await stepUp(api, credentials, 'BAU')
    expect(asked).toEqual([2, 1])
  })

  it('a cancelled prompt is a failure, not a success', async () => {
    const api = { beginStepUp: async () => ({ publicKey: { challenge: 'AQI' } }), finishStepUp: vi.fn(), beginRegistration: vi.fn(), finishRegistration: vi.fn() } as any
    await expect(stepUp(api, { get: async () => null } as any)).rejects.toThrow('passkey_cancelled')
    expect(api.finishStepUp).not.toHaveBeenCalled()
  })
})
