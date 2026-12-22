import { describe, expect, it } from 'vitest'
import type { Release } from '@/api/types'
// The command line's own tests run these commands too.
import commands from './rollback.cases.json'
import { wayBack } from './rollback'

const ref = (number: number) => ({ number, hash: `sha256:${number}` })
const release = (state: string, previous?: number): Release => ({
  id: 'rel-42', environment: 'production', policy: ref(7), previous: previous ? ref(previous) : undefined, state,
  stages: [5, 25, 100], stage: 0, stageSince: '', createdBy: 'oto', createdAt: '',
})

describe('the way back', () => {
  it('needs no command while nothing is in force', () => {
    for (const step of ['inventory', 'policy', 'check', 'simulation', 'proposal', 'approval']) {
      const w = wayBack(step, { revision: 7, stable: ref(5) })
      expect(w.command, step).toBeUndefined()
      expect(w.text, step).not.toBe('')
    }
  })

  it('halts what is rolling and returns from what is complete', () => {
    expect(wayBack('release', { release: release('rolling', 5), revision: 7, stable: ref(5) }).command).toBe(commands.rolling)
    expect(wayBack('release', { release: release('completed', 5), revision: 7, stable: ref(7) }).command).toBe(commands.completed)
    expect(wayBack('release', { release: release('halted', 5), revision: 7, stable: ref(5) }).command).toBeUndefined()
  })

  it('is known before the release starts', () => {
    expect(wayBack('release', { revision: 7, stable: ref(5) }).command).toBe(commands.completed)
  })

  it('says so when there is no earlier policy', () => {
    expect(wayBack('release', { revision: 7 })).toEqual({ text: expect.stringContaining('no earlier one') })
    expect(wayBack('release', { release: release('completed'), revision: 7, stable: ref(7) }).text).toContain('no earlier one')
  })
})
