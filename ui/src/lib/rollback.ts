import type { PolicyRef, Release } from '@/api/types'

export interface WayBack {
  text: string
  // What an operator types into a terminal; absent when nothing is in force.
  command?: string
}

// The way back from each step of onboarding, before it is taken. Until a
// release starts no instance has changed; from then on it is one command.
export function wayBack(step: string, ctx: { release?: Release; revision?: number; stable?: PolicyRef } = {}): WayBack {
  if (step !== 'release') {
    return { text: step === 'proposal' || step === 'approval' ? 'A revision that is not released changes nothing. To give it up, leave it.' : 'Nothing is applied in this step, so there is nothing to undo.' }
  }
  const { release, revision, stable } = ctx
  if (release?.state === 'rolling') {
    return { text: 'Stops the release; instances that already have the new policy get the previous one back.', command: `stit policy halt ${release.id}` }
  }
  if (release?.state === 'halted') {
    return { text: 'The release was halted; instances have the previous policy back.' }
  }
  const from = release ? release.policy.number : revision
  const to = release ? release.previous?.number : stable?.number
  if (!from) return { text: 'Nothing has been released yet.' }
  if (!to || to === from) {
    return { text: 'This is the first policy: there is no earlier one to return to. While it is being released it can be halted; afterwards the way forward is a corrected revision.' }
  }
  return { text: `${release ? 'Returns' : 'After the release, this returns'} to revision #${to}, in the same stages. Its approval still counts.`, command: `stit policy release --rollback-of ${from} --expected-stable ${from} ${to}` }
}
