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
  { value: '', label: 'All actions' },
  { value: 'decision.', label: 'Access and operation decisions' },
  { value: 'session.', label: 'Sessions' },
  { value: 'subject.', label: 'Subject revocations' },
  { value: 'breakglass.', label: 'Break-glass access' },
  { value: 'delegation.', label: 'AI tasks' },
  { value: 'operation.', label: 'Operation approvals' },
  { value: 'policy.', label: 'Policies' },
  { value: 'release.', label: 'Releases' },
  { value: 'incident.', label: 'Incidents' },
  { value: 'flow.', label: 'Flows through connectors' },
  { value: 'evidence.', label: 'Evidence' },
  { value: 'bundle.', label: 'Policy bundles' },
  { value: 'instance.', label: 'Instances' },
  { value: 'device.', label: 'Devices' },
  { value: 'management.', label: 'Management access' },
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
    <form class="filters" role="search" aria-label="Search the audit trail" @submit.prevent="load()">
      <label class="field f-cat">
        <span class="label">Action</span>
        <select v-model="f.actionPrefix" class="select select-sm">
          <option v-for="c in categories" :key="c.value" :value="c.value">{{ c.label }}</option>
        </select>
      </label>
      <div class="field">
        <span class="label" id="audit-outcome">Outcome</span>
        <div class="seg" role="group" aria-labelledby="audit-outcome">
          <button type="button" :aria-pressed="f.outcome === ''" @click="f.outcome = ''">All</button>
          <button type="button" :aria-pressed="f.outcome === 'ok'" @click="f.outcome = 'ok'">Success</button>
          <button type="button" :aria-pressed="f.outcome === 'deny'" @click="f.outcome = 'deny'">Denied</button>
        </div>
      </div>
      <label class="field">
        <span class="label">Who</span>
        <input v-model="f.actor" class="input input-sm" type="search" placeholder="e.g. oto" autocomplete="off" />
      </label>
      <label class="field">
        <span class="label">Resource</span>
        <input v-model="f.resource" class="input input-sm" type="search" placeholder="e.g. service/orders-db" autocomplete="off" />
      </label>
      <template v-if="!compact">
        <label class="field">
          <span class="label">Source</span>
          <input v-model="f.source" class="input input-sm" type="search" placeholder="control, conn-bg-1…" autocomplete="off" />
        </label>
        <label class="field">
          <span class="label">From</span>
          <input v-model="f.from" class="input input-sm" type="datetime-local" />
        </label>
        <label class="field">
          <span class="label">To</span>
          <input v-model="f.to" class="input input-sm" type="datetime-local" />
        </label>
      </template>
      <button v-if="filtered" type="button" class="btn btn-ghost btn-sm clear" @click="clear"><Icon name="x" />Clear filters</button>
    </form>

    <DataState
      :loading="loading"
      :error="error"
      :empty="events.length === 0"
      :rows="6"
      icon="search"
      empty-title="No events for these filters"
      empty-text="The control plane returned no record matching the search."
      @retry="load()"
    >
      <div class="table-wrap">
        <table class="table">
          <thead>
            <tr>
              <th class="right">#</th>
              <th>Time</th>
              <th>Action</th>
              <th>Who</th>
              <th>Resource</th>
              <th>Outcome</th>
              <th><span class="sr-only">Details</span></th>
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
                  <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-expanded="open === e.seq" :aria-label="`Details of event ${e.seq}`" @click.stop="open = open === e.seq ? null : e.seq">
                    <Icon :name="open === e.seq ? 'chevron-down' : 'chevron-right'" />
                  </button>
                </td>
              </tr>
              <tr v-if="open === e.seq" class="expand">
                <td colspan="7">
                  <div class="grid cols-2">
                    <dl class="kv">
                      <dt>Source</dt>
                      <dd>{{ e.source }}<template v-if="e.sourceSeq"> · source sequence number {{ e.sourceSeq }}</template></dd>
                      <dt>Who</dt>
                      <dd class="mono">{{ e.actor || '—' }}</dd>
                      <template v-if="e.reason">
                        <dt>Reason</dt>
                        <dd>{{ reasonText(e.reason) }}<span v-if="reasonText(e.reason) !== e.reason" class="muted mono"> · {{ e.reason }}</span></dd>
                      </template>
                      <template v-if="e.traceId">
                        <dt>Request trace</dt>
                        <dd class="mono">{{ e.traceId }}</dd>
                      </template>
                      <dt>Record hash</dt>
                      <dd class="mono">{{ e.hash }}</dd>
                      <dt>Previous hash</dt>
                      <dd class="mono">{{ e.prevHash }}</dd>
                    </dl>
                    <div class="stack stack-sm">
                      <span class="label">Recorded details</span>
                      <pre v-if="e.detail !== undefined && e.detail !== null" class="code">{{ pretty(e.detail) }}</pre>
                      <span v-else class="muted small">The event has no further details.</span>
                    </div>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
      <div class="more">
        <span class="muted small">Showing {{ count(events.length, 'event', 'events') }}</span>
        <button v-if="next" type="button" class="btn btn-sm" :disabled="loadingMore" @click="load(true)">
          <span v-if="loadingMore" class="spinner" />Load older
        </button>
        <span v-else class="muted small">End of the trail for these filters.</span>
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
