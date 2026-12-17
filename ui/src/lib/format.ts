// Formatting for Serbian (Latin script). Nothing here knows about the API.

const LOCALE = 'sr-Latn-RS'

const dateTime = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
const dateTimeFull = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
const timeOnly = new Intl.DateTimeFormat(LOCALE, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const dateOnly = new Intl.DateTimeFormat(LOCALE, { day: 'numeric', month: 'short', year: 'numeric' })
const numberFmt = new Intl.NumberFormat(LOCALE)
const pluralRules = new Intl.PluralRules('sr')

type DateInput = string | number | Date | null | undefined

/** Go's zero time and anything unparsable count as "no time". */
export function toDate(v: DateInput): Date | null {
  if (v === null || v === undefined || v === '') return null
  const d = v instanceof Date ? v : new Date(v)
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1971) return null
  return d
}

export function fmtDateTime(v: DateInput): string {
  const d = toDate(v)
  return d ? dateTime.format(d) : '—'
}
export function fmtDateTimeFull(v: DateInput): string {
  const d = toDate(v)
  return d ? dateTimeFull.format(d) : '—'
}
export function fmtTime(v: DateInput): string {
  const d = toDate(v)
  return d ? timeOnly.format(d) : '—'
}
export function fmtDate(v: DateInput): string {
  const d = toDate(v)
  return d ? dateOnly.format(d) : '—'
}
export function fmtNumber(n: number): string {
  return numberFmt.format(n)
}

/** Serbian has three forms: 1 instanca, 2 instance, 5 instanci. */
export function plural(n: number, one: string, few: string, many: string): string {
  switch (pluralRules.select(Math.abs(n))) {
    case 'one':
      return one
    case 'few':
      return few
    default:
      return many
  }
}
export function count(n: number, one: string, few: string, many: string): string {
  return `${fmtNumber(n)} ${plural(n, one, few, many)}`
}

/** A span of seconds in the largest two sensible units: "2 h 5 min". */
export function fmtSpan(totalSeconds: number): string {
  const s = Math.max(0, Math.round(totalSeconds))
  if (s < 60) return `${s} s`
  const m = Math.floor(s / 60)
  if (m < 60) return s % 60 && m < 5 ? `${m} min ${s % 60} s` : `${m} min`
  const h = Math.floor(m / 60)
  if (h < 48) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`
  const d = Math.floor(h / 24)
  return h % 24 ? `${d} d ${h % 24} h` : `${d} d`
}

/** "pre 5 min", "za 12 min", "upravo". */
export function fmtRelative(v: DateInput, now: number = Date.now()): string {
  const d = toDate(v)
  if (!d) return '—'
  const diff = (d.getTime() - now) / 1000
  if (Math.abs(diff) < 10) return 'upravo'
  return diff < 0 ? `pre ${fmtSpan(-diff)}` : `za ${fmtSpan(diff)}`
}

/** Parses a Go duration ("25h30m18s", "6s", "1.5s") into seconds. */
export function parseGoDuration(v: string | undefined | null): number | null {
  if (!v) return null
  const re = /(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)/g
  const unit: Record<string, number> = { ns: 1e-9, us: 1e-6, 'µs': 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 }
  let total = 0
  let matched = ''
  for (const m of v.matchAll(re)) {
    total += Number(m[1]) * (unit[m[2] ?? ''] ?? 0)
    matched += m[0]
  }
  return matched === v.replace(/^[-+]/, '') && matched !== '' ? total : null
}

export function fmtGoDuration(v: string | undefined | null): string {
  const s = parseGoDuration(v)
  return s === null ? '—' : fmtSpan(s)
}

/** The first characters of a content hash, without its algorithm prefix. */
export function shortHash(h: string | undefined | null, n = 10): string {
  if (!h) return '—'
  return h.replace(/^sha256:/, '').slice(0, n)
}

export function shortId(id: string | undefined | null, keep = 8): string {
  if (!id) return '—'
  const i = id.indexOf('-')
  const prefix = i > 0 && i <= 4 ? id.slice(0, i + 1) : ''
  const rest = id.slice(prefix.length)
  return rest.length > keep + 1 ? `${prefix}${rest.slice(0, keep)}…` : id
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['kB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toLocaleString(LOCALE, { maximumFractionDigits: v < 10 ? 1 : 0 })} ${units[i]}`
}

/** Amounts in policy are in the smallest unit of the currency. */
export function fmtMinorAmount(n: number): string {
  return (n / 100).toLocaleString(LOCALE, { minimumFractionDigits: 2, maximumFractionDigits: 2 })
}

export function initials(name: string): string {
  const parts = name.trim().split(/[\s._-]+/).filter(Boolean)
  const a = parts[0]?.[0] ?? '?'
  const b = parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? '') : (parts[0]?.[1] ?? '')
  return (a + b).toUpperCase()
}
