// A line diff of two policy sources, for the reviewer: what exactly would the
// approval cover. Longest common subsequence over lines, grouped into hunks
// with context, the way a unified diff reads.

export type DiffKind = 'same' | 'add' | 'del'

export interface DiffLine {
  kind: DiffKind
  text: string
  /** 1-based line number in the old text (absent for added lines). */
  a?: number
  /** 1-based line number in the new text (absent for removed lines). */
  b?: number
}

export interface Hunk {
  /** Lines of unchanged text skipped before this hunk. */
  skipped: number
  lines: DiffLine[]
  /** The nearest preceding line that names a document ("kind: …"), for orientation. */
  heading?: string
}

export interface DiffStats {
  added: number
  removed: number
}

function splitLines(text: string): string[] {
  if (text === '') return []
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
  if (lines[lines.length - 1] === '') lines.pop()
  return lines
}

// Above this many cells the table is not built; the changed region is shown
// as removed-then-added instead, which is still a correct diff.
const MAX_CELLS = 6_000_000

export function diffLines(oldText: string, newText: string): DiffLine[] {
  const a = splitLines(oldText)
  const b = splitLines(newText)
  const out: DiffLine[] = []

  // Policies mostly change in a few places: trim what is equal at both ends.
  let start = 0
  while (start < a.length && start < b.length && a[start] === b[start]) start++
  let endA = a.length
  let endB = b.length
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--
    endB--
  }
  for (let i = 0; i < start; i++) out.push({ kind: 'same', text: a[i]!, a: i + 1, b: i + 1 })

  const n = endA - start
  const m = endB - start
  if (n * m > MAX_CELLS) {
    for (let i = 0; i < n; i++) out.push({ kind: 'del', text: a[start + i]!, a: start + i + 1 })
    for (let j = 0; j < m; j++) out.push({ kind: 'add', text: b[start + j]!, b: start + j + 1 })
  } else if (n > 0 || m > 0) {
    // lcs[i][j] = length of the LCS of a[start+i..] and b[start+j..]
    const width = m + 1
    const lcs = new Uint32Array((n + 1) * width)
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        lcs[i * width + j] =
          a[start + i] === b[start + j] ? lcs[(i + 1) * width + j + 1]! + 1 : Math.max(lcs[(i + 1) * width + j]!, lcs[i * width + j + 1]!)
      }
    }
    let i = 0
    let j = 0
    while (i < n && j < m) {
      if (a[start + i] === b[start + j]) {
        out.push({ kind: 'same', text: a[start + i]!, a: start + i + 1, b: start + j + 1 })
        i++
        j++
      } else if (lcs[(i + 1) * width + j]! >= lcs[i * width + j + 1]!) {
        out.push({ kind: 'del', text: a[start + i]!, a: start + i + 1 })
        i++
      } else {
        out.push({ kind: 'add', text: b[start + j]!, b: start + j + 1 })
        j++
      }
    }
    for (; i < n; i++) out.push({ kind: 'del', text: a[start + i]!, a: start + i + 1 })
    for (; j < m; j++) out.push({ kind: 'add', text: b[start + j]!, b: start + j + 1 })
  }

  for (let k = 0; endA + k < a.length; k++) out.push({ kind: 'same', text: a[endA + k]!, a: endA + k + 1, b: endB + k + 1 })
  return out
}

export function diffStats(lines: DiffLine[]): DiffStats {
  let added = 0
  let removed = 0
  for (const l of lines) {
    if (l.kind === 'add') added++
    else if (l.kind === 'del') removed++
  }
  return { added, removed }
}

const KIND = /^kind:\s*(\S+)/
const NAME = /(?:^metadata:.*\bname:|^ {2}name:)\s*([\w-]+)/

/** Groups a diff into hunks: every change with `context` unchanged lines around it. */
export function toHunks(lines: DiffLine[], context = 3): Hunk[] {
  const keep = new Uint8Array(lines.length)
  lines.forEach((l, i) => {
    if (l.kind === 'same') return
    for (let k = Math.max(0, i - context); k <= Math.min(lines.length - 1, i + context); k++) keep[k] = 1
  })
  const hunks: Hunk[] = []
  let current: Hunk | null = null
  let skipped = 0
  // The document the walk is inside of, as "Kind/name".
  let kind = ''
  let name = ''
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!
    if (keep[i]) {
      if (!current) {
        current = { skipped, lines: [], heading: kind ? (name ? `${kind}/${name}` : kind) : undefined }
        hunks.push(current)
        skipped = 0
      }
      current.lines.push(line)
    } else {
      current = null
      skipped++
    }
    if (line.kind !== 'add') {
      const k = KIND.exec(line.text)
      if (k) {
        kind = k[1]!
        name = ''
      } else if (!name) {
        const n = NAME.exec(line.text)
        if (n) name = n[1]!
      }
    }
  }
  return hunks
}

/** Unchanged lines after the last hunk. */
export function trailingSkipped(lines: DiffLine[], hunks: Hunk[]): number {
  const shown = hunks.reduce((n, h) => n + h.skipped + h.lines.length, 0)
  return lines.length - shown
}
