import { describe, expect, it } from 'vitest'
import { count, fmtGoDuration, fmtRelative, fmtSpan, initials, parseGoDuration, plural, shortHash, shortId, toDate } from './format'

describe('format', () => {
  it('treats Go zero time as no time', () => {
    expect(toDate('0001-01-01T00:00:00Z')).toBeNull()
    expect(toDate('')).toBeNull()
    expect(toDate('2026-12-17T22:55:51+01:00')?.toISOString()).toBe('2026-12-17T21:55:51.000Z')
  })

  it('uses the two English plural forms', () => {
    const f = (n: number) => plural(n, 'instance', 'instances')
    expect([0, 1, 2, 5, 11, 21, 101].map(f)).toEqual(['instances', 'instance', 'instances', 'instances', 'instances', 'instances', 'instances'])
    expect(count(1, 'session', 'sessions')).toBe('1 session')
    expect(count(3, 'session', 'sessions')).toBe('3 sessions')
  })

  it('writes spans in at most two units', () => {
    expect(fmtSpan(42)).toBe('42 s')
    expect(fmtSpan(90)).toBe('1 min 30 s')
    expect(fmtSpan(600)).toBe('10 min')
    expect(fmtSpan(3 * 3600 + 5 * 60)).toBe('3 h 5 min')
    expect(fmtSpan(3 * 86400)).toBe('3 d')
  })

  it('says when something happened or will happen', () => {
    const now = Date.parse('2026-12-17T12:00:00Z')
    expect(fmtRelative('2026-12-17T11:55:00Z', now)).toBe('5 min ago')
    expect(fmtRelative('2026-12-17T12:20:00Z', now)).toBe('in 20 min')
    expect(fmtRelative('2026-12-17T12:00:03Z', now)).toBe('just now')
    expect(fmtRelative(undefined, now)).toBe('—')
  })

  it('reads Go durations', () => {
    expect(parseGoDuration('25h30m18s')).toBe(25 * 3600 + 30 * 60 + 18)
    expect(parseGoDuration('6s')).toBe(6)
    expect(parseGoDuration('1.5s')).toBe(1.5)
    expect(parseGoDuration('soon')).toBeNull()
    expect(fmtGoDuration('25h30m18s')).toBe('25 h 30 min')
    expect(fmtGoDuration(undefined)).toBe('—')
  })

  it('shortens hashes and identifiers without losing their kind', () => {
    expect(shortHash('sha256:a658a9d7a49c2e70c4a3')).toBe('a658a9d7a4')
    expect(shortId('ses-58cd0ea1fe6e884e82c587aed6f0dd00')).toBe('ses-58cd0ea1…')
    expect(shortId('inc-bbcb40d40048')).toBe('inc-bbcb40d4…')
    expect(shortId('short')).toBe('short')
  })

  it('makes initials', () => {
    expect(initials('Olga')).toBe('OL')
    expect(initials('ana-analyst')).toBe('AA')
    expect(initials('c-77')).toBe('C7')
  })
})
