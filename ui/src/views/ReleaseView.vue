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
    toast.ok('Objava je zaustavljena', 'Instance se vraćaju na prethodnu aktivnu reviziju.')
    await view.reload()
  }
}
</script>

<template>
  <div class="page">
    <RouterLink to="/politike" class="back-link"><Icon name="arrow-right" />Politike i objave</RouterLink>

    <DataState :loading="view.loading.value" :error="view.error.value" :rows="6" @retry="view.reload()">
      <template v-if="rel && view.data.value">
        <header class="page-head">
          <div>
            <div class="page-title-row">
              <h1>Objava revizije #{{ rel.policy.number }}</h1>
              <StatusBadge :tone="releaseStateTone(rel.state)" :icon="rel.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(rel.state) }}</StatusBadge>
            </div>
            <p class="lead">
              <template v-if="rel.previous">Zamenjuje reviziju #{{ rel.previous.number }}. </template>
              Pokrenuo {{ rel.createdBy }}, <TimeText :at="rel.createdAt" mode="datetime" />.
            </p>
          </div>
          <div class="row">
            <span v-if="rel.state === 'rolling'" class="muted small row row-tight"><span class="live" aria-hidden="true" />Osvežava se uživo</span>
            <button v-if="canHalt" type="button" class="btn btn-danger-quiet" @click="haltOpen = true"><Icon name="pause" />Zaustavi objavu</button>
          </div>
        </header>

        <div v-if="rel.state === 'halted'" class="callout is-danger" role="status">
          <Icon name="pause" />
          <div>
            <strong>Objava je zaustavljena.</strong>
            {{ haltReasonText(rel.reason) }}
            <template v-if="rel.finishedAt"> · <TimeText :at="rel.finishedAt" mode="datetime" /></template>
            <div class="muted small">Zaustavljena objava se ne nastavlja: instance ostaju na prethodnoj aktivnoj reviziji, a nova objava se pokreće iz revizije.</div>
          </div>
        </div>

        <section class="card">
          <div class="card-body stack stack-lg">
            <div class="progress-head">
              <div>
                <div class="eyebrow">Napredak</div>
                <div class="big">{{ view.data.value.percent }}%<small> instanci u obuhvatu</small></div>
              </div>
              <div>
                <div class="eyebrow">Potvrdile</div>
                <div class="big">{{ confirmed }}<small> / {{ targeted.length }}</small></div>
              </div>
              <div>
                <div class="eyebrow">{{ rel.state === 'rolling' ? 'Tekuća faza traje' : rel.state === 'halted' ? 'Zaustavljena' : 'Završena' }}</div>
                <div class="big small-big">
                  <template v-if="rel.state === 'rolling'">{{ stageFor }}</template>
                  <TimeText v-else :at="rel.finishedAt" mode="datetime" />
                </div>
              </div>
              <div class="hashes">
                <div class="eyebrow">Sadržaj</div>
                <div class="small">revizija #{{ rel.policy.number }} <HashText :value="rel.policy.hash" /></div>
                <div v-if="rel.previous" class="small muted">prethodna #{{ rel.previous.number }} <HashText :value="rel.previous.hash" /></div>
              </div>
            </div>
            <RolloutStages :release="rel" />
            <div class="row row-tight">
              <StatusBadge v-for="[status, n] in counts" :key="status" :tone="instanceStatusTone(status)" :icon="status === 'confirmed' ? 'check' : undefined">{{ n }} · {{ instanceStatusLabel(status).toLowerCase() }}</StatusBadge>
            </div>
            <div v-if="rel.state === 'rolling' && waiting.length" class="callout is-warn">
              <Icon name="clock" />
              <div>
                <strong>Faza čeka {{ count(waiting.length, 'instancu', 'instance', 'instanci') }}:</strong>
                {{ waiting.map((i) => i.name).join(', ') }}. Sledeća faza ne počinje dok sve ciljane instance ne potvrde paket.
              </div>
            </div>
            <p v-if="rel.note" class="note"><span class="eyebrow">Napomena operatera</span>{{ rel.note }}</p>
          </div>
        </section>

        <section class="card">
          <header class="card-head">
            <div>
              <h2>Instance</h2>
              <div class="sub">Šta svaka instanca trenutno primenjuje i da li je potvrdila kandidata.</div>
            </div>
          </header>
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Instanca</th>
                  <th>Lokacija</th>
                  <th>U ovoj fazi</th>
                  <th>Stanje</th>
                  <th>Primenjuje</th>
                  <th>Poslednje javljanje</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="i in instances" :key="i.name">
                  <td>
                    <div class="cell-main">{{ i.name }}</div>
                    <div class="cell-sub">{{ instanceKindLabel(i.kind) }}</div>
                  </td>
                  <td>{{ i.site || '—' }}</td>
                  <td>{{ i.targeted ? 'Da' : 'Ne' }}</td>
                  <td>
                    <StatusBadge :tone="instanceStatusTone(i.status)" :icon="i.status === 'confirmed' ? 'check' : undefined">{{ instanceStatusLabel(i.status) }}</StatusBadge>
                    <div v-if="i.reason" class="cell-sub">{{ i.reason }}</div>
                  </td>
                  <td>
                    <template v-if="i.policy">revizija #{{ i.policy.number }} <HashText :value="i.policy.hash" :length="8" /></template>
                    <span v-else class="muted">—</span>
                  </td>
                  <td class="nowrap"><TimeText :at="i.lastSeen" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <ReasonDialog :open="haltOpen" title="Zaustavi objavu" confirm-label="Zaustavi objavu" danger :busy="halting.busy.value" :error="halting.error.value" placeholder="Šta ste primetili" @close="haltOpen = false" @submit="halt">
          <p class="small">Instance koje su već primile kandidata vraćaju se na prethodnu aktivnu reviziju. Zaustavljena objava se ne nastavlja — posle ispravke pokreće se nova.</p>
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
