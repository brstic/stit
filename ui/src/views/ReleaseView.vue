<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { api, ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import ReasonDialog from '@/components/ReasonDialog.vue'
import RolloutStages from '@/components/RolloutStages.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import { now, toast } from '@/composables/ui'
import type { ReleaseView } from '@/api/types'
import { useAction, useLoad, type Loaded } from '@/composables/useLoad'
import { count, fmtSpan, toDate } from '@/lib/format'
import { haltReasonText, instanceKindLabel, instanceStatusLabel, instanceStatusTone, releaseStateLabel, releaseStateTone } from '@/lib/labels'

const route = useRoute()
const id = computed(() => String(route.params.id))
const view: Loaded<ReleaseView> = useLoad(() => api.release(id.value), { watch: id, poll: (): number => (view.data.value?.release.state === 'rolling' ? 4000 : 0) })

const rel = computed(() => view.data.value?.release)
// Instances of the current stage first; the API lists them by name.
const instances = computed(() => [...(view.data.value?.instances ?? [])].sort((a, b) => Number(b.targeted) - Number(a.targeted) || a.name.localeCompare(b.name)))
const stageFor = computed(() => {
  const since = toDate(rel.value?.stageSince)
  return since ? fmtSpan(Math.max(0, (now.value - since.getTime()) / 1000)) : '—'
})
const targeted = computed(() => instances.value.filter((i) => i.targeted))
const confirmed = computed(() => targeted.value.filter((i) => i.status === 'confirmed').length)
const counts = computed(() => Object.entries(view.data.value?.counts ?? {}).sort((a, b) => b[1] - a[1]))
const waiting = computed(() => targeted.value.filter((i) => i.status !== 'confirmed'))

const canHalt = computed(() => session.hasRole(ROLE.operator) && rel.value?.state === 'rolling')
const haltOpen = ref(false)
const halting = useAction()
async function halt(payload: { reason: string }) {
  const r = await halting.run(() => api.haltRelease(id.value, payload.reason))
  if (r) {
    haltOpen.value = false
    toast.ok('Release halted', 'Instances are returning to the previous active revision.')
    await view.reload()
  }
}
</script>

<template>
  <div class="page">
    <RouterLink to="/policies" class="back-link"><Icon name="arrow-right" />Policies and releases</RouterLink>

    <DataState :loading="view.loading.value" :error="view.error.value" :rows="6" @retry="view.reload()">
      <template v-if="rel && view.data.value">
        <header class="page-head">
          <div>
            <div class="page-title-row">
              <h1>Release of revision #{{ rel.policy.number }}</h1>
              <StatusBadge :tone="releaseStateTone(rel.state)" :icon="rel.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(rel.state) }}</StatusBadge>
            </div>
            <p class="lead">
              <template v-if="rel.previous">Replaces revision #{{ rel.previous.number }}. </template>
              Started by {{ rel.createdBy }}, <TimeText :at="rel.createdAt" mode="datetime" />.
            </p>
          </div>
          <div class="row">
            <span v-if="rel.state === 'rolling'" class="muted small row row-tight"><span class="live" aria-hidden="true" />Updating live</span>
            <button v-if="canHalt" type="button" class="btn btn-danger-quiet" @click="haltOpen = true"><Icon name="pause" />Halt release</button>
          </div>
        </header>

        <div v-if="rel.state === 'halted'" class="callout is-danger" role="status">
          <Icon name="pause" />
          <div>
            <strong>The release is halted.</strong>
            {{ haltReasonText(rel.reason) }}
            <template v-if="rel.finishedAt"> · <TimeText :at="rel.finishedAt" mode="datetime" /></template>
            <div class="muted small">A halted release does not resume: instances stay on the previous active revision, and a new release is started from a revision.</div>
          </div>
        </div>

        <section class="card">
          <div class="card-body stack stack-lg">
            <div class="progress-head">
              <div>
                <div class="eyebrow">Progress</div>
                <div class="big">{{ view.data.value.percent }}%<small> of instances in scope</small></div>
              </div>
              <div>
                <div class="eyebrow">Confirmed</div>
                <div class="big">{{ confirmed }}<small> / {{ targeted.length }}</small></div>
              </div>
              <div>
                <div class="eyebrow">{{ rel.state === 'rolling' ? 'Current stage running for' : rel.state === 'halted' ? 'Halted' : 'Completed' }}</div>
                <div class="big small-big">
                  <template v-if="rel.state === 'rolling'">{{ stageFor }}</template>
                  <TimeText v-else :at="rel.finishedAt" mode="datetime" />
                </div>
              </div>
              <div class="hashes">
                <div class="eyebrow">Content</div>
                <div class="small">revision #{{ rel.policy.number }} <HashText :value="rel.policy.hash" /></div>
                <div v-if="rel.previous" class="small muted">previous #{{ rel.previous.number }} <HashText :value="rel.previous.hash" /></div>
              </div>
            </div>
            <RolloutStages :release="rel" />
            <div class="row row-tight">
              <StatusBadge v-for="[status, n] in counts" :key="status" :tone="instanceStatusTone(status)" :icon="status === 'confirmed' ? 'check' : undefined">{{ n }} · {{ instanceStatusLabel(status).toLowerCase() }}</StatusBadge>
            </div>
            <div v-if="rel.state === 'rolling' && waiting.length" class="callout is-warn">
              <Icon name="clock" />
              <div>
                <strong>Stage waiting for {{ count(waiting.length, 'instance', 'instances') }}:</strong>
                {{ waiting.map((i) => i.name).join(', ') }}. The next stage does not begin until all targeted instances confirm the bundle.
              </div>
            </div>
            <p v-if="rel.note" class="note"><span class="eyebrow">Operator note</span>{{ rel.note }}</p>
          </div>
        </section>

        <section class="card">
          <header class="card-head">
            <div>
              <h2>Instances</h2>
              <div class="sub">What each instance currently enforces and whether it has confirmed the candidate.</div>
            </div>
          </header>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Instance</th>
                  <th>Site</th>
                  <th>In this stage</th>
                  <th>State</th>
                  <th>Enforcing</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="i in instances" :key="i.name">
                  <td>
                    <div class="cell-main">{{ i.name }}</div>
                    <div class="cell-sub">{{ instanceKindLabel(i.kind) }}</div>
                  </td>
                  <td>{{ i.site || '—' }}</td>
                  <td>{{ i.targeted ? 'Yes' : 'No' }}</td>
                  <td>
                    <StatusBadge :tone="instanceStatusTone(i.status)" :icon="i.status === 'confirmed' ? 'check' : undefined">{{ instanceStatusLabel(i.status) }}</StatusBadge>
                    <div v-if="i.reason" class="cell-sub">{{ i.reason }}</div>
                  </td>
                  <td>
                    <template v-if="i.policy">revision #{{ i.policy.number }} <HashText :value="i.policy.hash" :length="8" /></template>
                    <span v-else class="muted">—</span>
                  </td>
                  <td class="nowrap"><TimeText :at="i.lastSeen" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <ReasonDialog :open="haltOpen" title="Halt release" confirm-label="Halt release" danger :busy="halting.busy.value" :error="halting.error.value" placeholder="What you noticed" @close="haltOpen = false" @submit="halt">
          <p class="small">Instances that already received the candidate return to the previous active revision. A halted release does not resume — after a fix, a new one is started.</p>
        </ReasonDialog>
      </template>
    </DataState>
  </div>
</template>

<style scoped>
.progress-head {
  display: grid;
  grid-template-columns: repeat(3, minmax(120px, max-content)) minmax(0, 1fr);
  gap: var(--s4) var(--s10);
  align-items: start;
}
.big {
  font-size: var(--text-3xl);
  font-weight: 650;
  letter-spacing: -0.03em;
  line-height: 1.2;
  font-variant-numeric: tabular-nums;
}
.big small {
  font-size: var(--text-md);
  font-weight: 500;
  color: var(--text-3);
  letter-spacing: 0;
}
.small-big {
  font-size: var(--text-xl);
  line-height: 1.75;
}
.hashes {
  justify-self: end;
  text-align: right;
}
.note {
  font-size: var(--text-sm);
  color: var(--text-2);
  max-width: 80ch;
}
.note .eyebrow {
  display: block;
  margin-bottom: 2px;
}
.live {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--brand);
  animation: pulse 1.6s ease-in-out infinite;
}
@keyframes pulse {
  50% {
    opacity: 0.3;
  }
}
@media (max-width: 860px) {
  .progress-head {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .hashes {
    justify-self: start;
    text-align: left;
  }
}
</style>
