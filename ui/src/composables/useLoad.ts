import { getCurrentScope, onScopeDispose, ref, shallowRef, watch, type Ref, type ShallowRef, type WatchSource } from 'vue'
import { ApiError } from '@/api/client'

export function asApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e
  return new ApiError({ status: 0, code: 'client_error', message: e instanceof Error ? e.message : String(e) })
}

export interface Loaded<T> {
  data: ShallowRef<T | undefined>
  error: Ref<ApiError | null>
  /** True until the first answer (or failure) arrives. */
  loading: Ref<boolean>
  /** True while data already shown is being fetched again. */
  refreshing: Ref<boolean>
  loadedAt: Ref<number>
  reload: () => Promise<void>
}

export interface LoadOptions {
  /** Fetch again every so many milliseconds while the tab is visible; 0 stops. */
  poll?: number | (() => number)
  /** Start over (dropping what is shown) when any of these change. */
  watch?: WatchSource | WatchSource[]
  immediate?: boolean
}

/**
 * Loads something from the API and keeps the three states a view must show:
 * waiting, failed, loaded. A refresh never blanks what is already on screen.
 */
export function useLoad<T>(fn: () => Promise<T>, options: LoadOptions = {}): Loaded<T> {
  const data = shallowRef<T>()
  const error = ref<ApiError | null>(null)
  const loading = ref(options.immediate !== false)
  const refreshing = ref(false)
  const loadedAt = ref(0)
  let seq = 0
  let timer: ReturnType<typeof setTimeout> | undefined
  let disposed = false

  const interval = () => (typeof options.poll === 'function' ? options.poll() : (options.poll ?? 0))

  function schedule() {
    if (timer) clearTimeout(timer)
    const ms = interval()
    if (!ms || disposed) return
    timer = setTimeout(() => {
      if (typeof document !== 'undefined' && document.hidden) schedule()
      else void run(false)
    }, ms)
  }

  async function run(reset: boolean) {
    const mine = ++seq
    if (reset) {
      data.value = undefined
      error.value = null
    }
    if (data.value === undefined) loading.value = true
    else refreshing.value = true
    try {
      const v = await fn()
      if (mine !== seq || disposed) return
      data.value = v
      error.value = null
      loadedAt.value = Date.now()
    } catch (e) {
      if (mine !== seq || disposed) return
      error.value = asApiError(e)
    } finally {
      if (mine === seq) {
        loading.value = false
        refreshing.value = false
        schedule()
      }
    }
  }

  if (options.watch) watch(options.watch, () => void run(true))
  if (options.immediate !== false) void run(false)

  if (getCurrentScope()) {
    onScopeDispose(() => {
      disposed = true
      if (timer) clearTimeout(timer)
    })
  }

  return { data, error, loading, refreshing, loadedAt, reload: () => run(false) }
}

/** Runs a change and keeps its busy and failed states for the form that started it. */
export function useAction() {
  const busy = ref(false)
  const error = ref<ApiError | null>(null)
  async function run<T>(fn: () => Promise<T>): Promise<T | undefined> {
    if (busy.value) return undefined
    busy.value = true
    error.value = null
    try {
      return await fn()
    } catch (e) {
      error.value = asApiError(e)
      return undefined
    } finally {
      busy.value = false
    }
  }
  return { busy, error, run, reset: () => (error.value = null) }
}
