import { describe, expect, it } from 'vitest'
import { haltReasonText, reasonLabel } from './labels'

describe('reasonLabel', () => {
  it('falls back to the code the server sent when it has no label', () => {
    expect(reasonLabel('some_new_reason')).toBe('some_new_reason')
  })
})

describe('haltReasonText', () => {
  it('renders an operator halt with the operator’s own words', () => {
    expect(haltReasonText('halted by operator: agent-app-2 se ne javlja')).toBe('Zaustavio operater: agent-app-2 se ne javlja')
  })

  it('names the instance that rejected the bundle', () => {
    expect(haltReasonText('instance conn-bg-1 rejected the bundle: some_new_reason')).toBe('Instanca conn-bg-1 je odbila paket: some_new_reason')
  })

  it('names the instance that went silent', () => {
    expect(haltReasonText('instance agent-app-2 stopped reporting after receiving the candidate')).toBe('Instanca agent-app-2 je prestala da se javlja pošto je primila kandidata')
  })

  it('shows anything else as received', () => {
    expect(haltReasonText('something the console does not know')).toBe('something the console does not know')
    expect(haltReasonText(undefined)).toBe('')
  })
})
