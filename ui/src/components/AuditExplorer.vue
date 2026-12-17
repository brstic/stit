<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import type { ApiError } from '@/api/client'
import type { AuditFilter } from '@/api/endpoints'
import type { AuditEvent } from '@/api/types'
import { api } from '@/auth/session'
import { asApiError } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { actionLabel, outcomeLabel, reasonLabel } from '@/lib/labels'
import DataState from './DataState.vue'
import Icon from './Icon.vue'
import StatusBadge from './StatusBadge.vue'
import TimeText from './TimeText.vue'
import Who from './Who.vue'

// Search over the audit trail. Every filter is applied by the control plane;
// the console only pages through what it returns.
const props = withDefaults(defineProps<{ initial?: AuditFilter; pageSize?: number; compact?: boolean }>(), { pageSize: 50 })

const categories: { value: string; label: string }[] = [
  { value: '', label: 'Sve radnje' },
  { value: 'decision.', label: 'Odluke o pristupu i operacijama' },
  { value: 'session.', label: 'Sesije' },
  { value: 'subject.', label: 'Opozivi subjekata' },
  { value: 'breakglass.', label: 'Hitni pristup' },
  { value: 'delegation.', label: 'AI zadaci' },
  { value: 'operation.', label: 'Odobrenja operacija' },
  { value: 'policy.', label: 'Politike' },
  { value: 'release.', label: 'Objave' },
  { value: 'incident.', label: 'Incidenti' },
  { value: 'flow.', label: 'Tokovi kroz konektore' },
  { value: 'evidence.', label: 'Dokazi' },
  { value: 'bundle.', label: 'Paketi politike' },
  { value: 'instance.', label: 'Instance' },
  { value: 'device.', label: 'Uređaji' },
  { value: 'management.', label: 'Upravljački pristup' },
]

const f = reactive({
  actionPrefix: props.initial?.actionPrefix ?? '',
  outcome: props.initial?.outcome ?? '',
  actor: props.initial?.actor ?? '',
  resource: props.initial?.resource ?? '',
  source: props.initial?.source ?? '',
  from: '',
  to: '',
})

const events = ref<AuditEvent[]>([])
const next = ref<number | undefined>()
const loading = ref(true)
const loadingMore = ref(false)
const error = ref<ApiError | null>(null)
const open = ref<number | null>(null)
let seq = 0

function toRfc3339(local: string): string | undefined {
  if (!local) return undefined
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

function query(before?: number): AuditFilter {
  return {
    limit: props.pageSize,
    before,
    actionPrefix: f.actionPrefix || undefined,
    outcome: f.outcome || undefined,
    actor: f.actor.trim() || undefined,
    resource: f.resource.trim() || undefined,
    source: f.source.trim() || undefined,
    from: toRfc3339(f.from),
    to: toRfc3339(f.to),
  }
}

async function load(more = false) {
  const mine = ++seq
  if (more) loadingMore.value = true
  else {
    loading.value = true
    open.value = null
  }
  try {
    const page = await api.audit(query(more ? next.value : undefined))
    if (mine !== seq) return
    events.value = more ? [...events.value, ...page.events] : page.events
    next.value = page.next
    error.value = null
  } catch (e) {
    if (mine !== seq) return
    error.value = asApiError(e)
  } finally {
    if (mine === seq) {
      loading.value = false
      loadingMore.value = false
    }
  }
}

let debounce: ReturnType<typeof setTimeout> | undefined
watch(
  () => [f.actionPrefix, f.outcome, f.from, f.to],
  () => void load(),
)
watch(
  () => [f.actor, f.resource, f.source],
  () => {
    if (debounce) clearTimeout(debounce)
    debounce = setTimeout(() => void load(), 350)
  },
)
void load()
defineExpose({ reload: () => load() })

const filtered = computed(() => !!(f.actionPrefix || f.outcome || f.actor || f.resource || f.source || f.from || f.to))
function clear() {
  Object.assign(f, { actionPrefix: '', outcome: '', actor: '', resource: '', source: '', from: '', to: '' })
}
const reasonText = (r: string | undefined) => (r ? reasonLabel(r) : '')
const pretty = (v: unknown) => JSON.stringify(v, null, 2)
</script>

<template>
  <div class="audit">
    <form class="filters" role="search" aria-label="Pretraga revizionog traga" @submit.prevent="load()">
      <label class="field f-cat">
        <span class="label">Radnja</span>
        <select v-model="f.actionPrefix" class="select select-sm">
          <option v-for="c in categories" :key="c.value" :value="c.value">{{ c.label }}</option>
        </select>
      </label>
      <div class="field">
        <span class="label" id="audit-outcome">Ishod</span>
        <div class="seg" role="group" aria-labelledby="audit-outcome">
          <button type="button" :aria-pressed="f.outcome === ''" @click="f.outcome = ''">Svi</button>
          <button type="button" :aria-pressed="f.outcome === 'ok'" @click="f.outcome = 'ok'">Uspeh</button>
          <button type="button" :aria-pressed="f.outcome === 'deny'" @click="f.outcome = 'deny'">Odbijeno</button>
        </div>
      </div>
      <label class="field">
        <span class="label">Ko</span>
        <input v-model="f.actor" class="input input-sm" type="search" placeholder="npr. oto" autocomplete="off" />
      </label>
      <label class="field">
        <span class="label">Resurs</span>
        <input v-model="f.resource" class="input input-sm" type="search" placeholder="npr. service/orders-db" autocomplete="off" />
      </label>
      <template v-if="!compact">
        <label class="field">
          <span class="label">Izvor</span>
          <input v-model="f.source" class="input input-sm" type="search" placeholder="control, conn-bg-1…" autocomplete="off" />
        </label>
        <label class="field">
          <span class="label">Od</span>
          <input v-model="f.from" class="input input-sm" type="datetime-local" />
        </label>
        <label class="field">
          <span class="label">Do</span>
          <input v-model="f.to" class="input input-sm" type="datetime-local" />
        </label>
      </template>
      <button v-if="filtered" type="button" class="btn btn-ghost btn-sm clear" @click="clear"><Icon name="x" />Poništi filtere</button>
    </form>

    <DataState
      :loading="loading"
      :error="error"
      :empty="events.length === 0"
      :rows="6"
      icon="search"
      empty-title="Nema događaja za ove filtere"
      empty-text="Kontrolna ravan nije vratila nijedan zapis koji odgovara pretrazi."
      @retry="load()"
    >
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th class="right">#</th>
              <th>Vreme</th>
              <th>Radnja</th>
              <th>Ko</th>
              <th>Resurs</th>
              <th>Ishod</th>
              <th><span class="sr-only">Detalji</span></th>
            </tr>
          </thead>
          <tbody>
            <template v-for="e in events" :key="e.seq">
              <tr class="is-clickable" :class="{ 'is-selected': open === e.seq }" @click="open = open === e.seq ? null : e.seq">
                <td class="right seq">{{ e.seq }}</td>
                <td class="nowrap"><TimeText :at="e.time" mode="datetime" /></td>
                <td>
                  <div class="cell-main">{{ actionLabel(e.action) }}</div>
                  <div class="cell-sub mono">{{ e.action }}</div>
                </td>
                <td class="actor"><Who :subject="e.actor" /></td>
                <td class="res">{{ e.resource || '—' }}</td>
                <td>
                  <StatusBadge :tone="e.outcome === 'ok' ? 'neutral' : 'danger'">{{ outcomeLabel(e.outcome) }}</StatusBadge>
                  <div v-if="e.reason && e.outcome !== 'ok'" class="cell-sub">{{ reasonText(e.reason) }}</div>
                </td>
                <td class="actions">
                  <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-expanded="open === e.seq" :aria-label="`Detalji događaja ${e.seq}`" @click.stop="open = open === e.seq ? null : e.seq">
                    <Icon :name="open === e.seq ? 'chevron-down' : 'chevron-right'" />
                  </button>
                </td>
              </tr>
              <tr v-if="open === e.seq" class="expand">
                <td colspan="7">
                  <div class="grid cols-2">
                    <dl class="kv">
                      <dt>Izvor</dt>
                      <dd>{{ e.source }}<template v-if="e.sourceSeq"> · redni broj izvora {{ e.sourceSeq }}</template></dd>
                      <dt>Ko</dt>
                      <dd class="mono">{{ e.actor || '—' }}</dd>
                      <template v-if="e.reason">
                        <dt>Razlog</dt>
                        <dd>{{ reasonText(e.reason) }}<span v-if="reasonText(e.reason) !== e.reason" class="muted mono"> · {{ e.reason }}</span></dd>
                      </template>
                      <template v-if="e.traceId">
                        <dt>Trag zahteva</dt>
                        <dd class="mono">{{ e.traceId }}</dd>
                      </template>
                      <dt>Hash zapisa</dt>
                      <dd class="mono">{{ e.hash }}</dd>
                      <dt>Prethodni hash</dt>
                      <dd class="mono">{{ e.prevHash }}</dd>
                    </dl>
                    <div class="stack stack-sm">
                      <span class="label">Zabeleženi detalji</span>
                      <pre v-if="e.detail !== undefined && e.detail !== null" class="code">{{ pretty(e.detail) }}</pre>
                      <span v-else class="muted small">Događaj nema dodatnih detalja.</span>
                    </div>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <div class="more">
        <span class="muted small">Prikazano {{ count(events.length, 'događaj', 'događaja', 'događaja') }}</span>
        <button v-if="next" type="button" class="btn btn-sm" :disabled="loadingMore" @click="load(true)">
          <span v-if="loadingMore" class="spinner" />Učitaj starije
        </button>
        <span v-else class="muted small">Kraj traga za ove filtere.</span>
      </div>
    </DataState>
  </div>
</template>

<style scoped>
.filters {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: var(--s3) var(--s4);
  padding: var(--s4) var(--s5);
  border-bottom: 1px solid var(--border);
}
.filters .field {
  flex: 1 1 150px;
  max-width: 240px;
}
.filters .f-cat {
  flex-basis: 220px;
  max-width: 280px;
}
.filters .field:has(.seg) {
  flex: 0 0 auto;
}
.filters .label {
  font-size: var(--text-xs);
  color: var(--text-2);
}
.filters .seg {
  padding: 2px;
}
.filters .seg button {
  height: 26px;
}
.clear {
  margin-left: auto;
}
.seq {
  color: var(--text-3);
  font-variant-numeric: tabular-nums;
}
.actor {
  max-width: 180px;
}
.res {
  font-family: var(--font-mono);
  font-size: 0.75rem;
  white-space: nowrap;
}
.audit .table {
  min-width: 880px;
}
.more {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: var(--s3) var(--s5);
  border-top: 1px solid var(--border);
}
.expand .code {
  max-height: 260px;
  background: var(--surface);
}
.expand .kv {
  align-content: start;
}
</style>
