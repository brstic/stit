import { describe, expect, it } from 'vitest'
import { diffLines, diffStats, toHunks, trailingSkipped } from './diff'

const text = (lines: string[]) => lines.join('\n') + '\n'

describe('diffLines', () => {
  it('reports identical texts as unchanged', () => {
    const d = diffLines('a\nb\n', 'a\nb\n')
    expect(d.map((l) => l.kind)).toEqual(['same', 'same'])
    expect(diffStats(d)).toEqual({ added: 0, removed: 0 })
  })

  it('finds a changed line as one removal and one addition, with line numbers of both sides', () => {
    const d = diffLines(text(['spec:', '  maxSessionSeconds: 1800', '  requireDevice: true']), text(['spec:', '  maxSessionSeconds: 900', '  requireDevice: true']))
    expect(d).toEqual([
      { kind: 'same', text: 'spec:', a: 1, b: 1 },
      { kind: 'del', text: '  maxSessionSeconds: 1800', a: 2 },
      { kind: 'add', text: '  maxSessionSeconds: 900', b: 2 },
      { kind: 'same', text: '  requireDevice: true', a: 3, b: 3 },
    ])
  })

  it('handles insertions and deletions in the middle', () => {
    const d = diffLines(text(['a', 'b', 'c', 'd']), text(['a', 'c', 'x', 'd']))
    expect(d.map((l) => `${l.kind[0]}${l.text}`)).toEqual(['sa', 'db', 'sc', 'ax', 'sd'])
    expect(diffStats(d)).toEqual({ added: 1, removed: 1 })
  })

  it('handles an empty side', () => {
    expect(diffLines('', 'a\nb\n').map((l) => l.kind)).toEqual(['add', 'add'])
    expect(diffLines('a\nb\n', '').map((l) => l.kind)).toEqual(['del', 'del'])
    expect(diffLines('', '')).toEqual([])
  })

  it('ignores the kind of line ending and a missing final newline', () => {
    expect(diffStats(diffLines('a\r\nb\r\n', 'a\nb'))).toEqual({ added: 0, removed: 0 })
  })

  it('reconstructs both texts from the result', () => {
    const a = ['kind: Service', 'metadata: {name: x}', 'spec:', '  owner: a', '  site: s', '  protocol: ssh', '']
    const b = ['kind: Service', 'metadata: {name: x}', 'spec:', '  owner: b', '  protocol: ssh', '  critical: true', '']
    const d = diffLines(a.join('\n'), b.join('\n'))
    expect(d.filter((l) => l.kind !== 'add').map((l) => l.text)).toEqual(a.slice(0, -1))
    expect(d.filter((l) => l.kind !== 'del').map((l) => l.text)).toEqual(b.slice(0, -1))
    // Numbers on each side are consecutive.
    expect(d.filter((l) => l.a !== undefined).map((l) => l.a)).toEqual([1, 2, 3, 4, 5, 6])
    expect(d.filter((l) => l.b !== undefined).map((l) => l.b)).toEqual([1, 2, 3, 4, 5, 6])
  })
})

describe('toHunks', () => {
  const before = Array.from({ length: 40 }, (_, i) => `line ${i + 1}`)
  const after = [...before]
  after[9] = 'changed 10'
  after[29] = 'changed 30'
  const d = diffLines(text(before), text(after))

  it('keeps the requested context around every change and skips the rest', () => {
    const hunks = toHunks(d, 2)
    expect(hunks).toHaveLength(2)
    expect(hunks[0]!.skipped).toBe(7)
    expect(hunks[0]!.lines.map((l) => l.text)).toEqual(['line 8', 'line 9', 'line 10', 'changed 10', 'line 11', 'line 12'])
    expect(hunks[1]!.skipped).toBe(15)
    expect(trailingSkipped(d, hunks)).toBe(8)
  })

  it('merges changes whose context overlaps into one hunk', () => {
    const near = [...before]
    near[9] = 'x'
    near[12] = 'y'
    const hunks = toHunks(diffLines(text(before), text(near)), 3)
    expect(hunks).toHaveLength(1)
    expect(diffStats(hunks[0]!.lines)).toEqual({ added: 2, removed: 2 })
  })

  it('names the policy document a hunk is in', () => {
    const doc = (name: string, ttl: number) => ['apiVersion: stit/v1', 'kind: AccessPolicy', `metadata: {tenant: workshop, environment: production, name: ${name}}`, 'spec:', '  service: orders-db', '  requireDevice: true', '  maxRisk: medium', `  maxSessionSeconds: ${ttl}`, '---']
    const a = text([...doc('dba-orders-db', 1800), ...doc('ops-admin-ssh', 3600)])
    const b = text([...doc('dba-orders-db', 900), ...doc('ops-admin-ssh', 3600)])
    const hunks = toHunks(diffLines(a, b), 1)
    expect(hunks).toHaveLength(1)
    expect(hunks[0]!.heading).toBe('AccessPolicy/dba-orders-db')
  })

  it('produces nothing for texts without differences', () => {
    expect(toHunks(diffLines('a\n', 'a\n'))).toEqual([])
  })
})
