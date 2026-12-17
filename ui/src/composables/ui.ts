import { reactive, ref } from 'vue'

// ---- theme -----------------------------------------------------------------

export type Theme = 'system' | 'light' | 'dark'
const THEME_KEY = 'stit.theme'

function storedTheme(): Theme {
  try {
    const v = localStorage.getItem(THEME_KEY)
    return v === 'light' || v === 'dark' ? v : 'system'
  } catch {
    return 'system'
  }
}

export const theme = ref<Theme>(typeof localStorage === 'undefined' ? 'system' : storedTheme())

export function setTheme(t: Theme) {
  theme.value = t
  const root = document.documentElement
  if (t === 'system') delete root.dataset.theme
  else root.dataset.theme = t
  try {
    if (t === 'system') localStorage.removeItem(THEME_KEY)
    else localStorage.setItem(THEME_KEY, t)
  } catch {
    // Storage may be unavailable; the choice then lasts for this page only.
  }
}

// ---- toasts ----------------------------------------------------------------

export interface Toast {
  id: number
  tone: 'ok' | 'danger' | 'info'
  title: string
  body?: string
}

export const toasts = reactive<Toast[]>([])
let nextToast = 1

function push(tone: Toast['tone'], title: string, body?: string) {
  const id = nextToast++
  toasts.push({ id, tone, title, body })
  setTimeout(() => dismissToast(id), tone === 'danger' ? 9000 : 5500)
}

export function dismissToast(id: number) {
  const i = toasts.findIndex((t) => t.id === id)
  if (i >= 0) toasts.splice(i, 1)
}

export const toast = {
  ok: (title: string, body?: string) => push('ok', title, body),
  info: (title: string, body?: string) => push('info', title, body),
  error: (title: string, body?: string) => push('danger', title, body),
}

// ---- clock -----------------------------------------------------------------

/** The current time, refreshed often enough for "pre 5 min" to stay true. */
export const now = ref(Date.now())
if (typeof window !== 'undefined') {
  setInterval(() => (now.value = Date.now()), 5000)
}
