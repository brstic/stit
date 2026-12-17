<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { api, ROLE, session } from '@/auth/session'
import AppDialog from '@/components/AppDialog.vue'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import EventTimeline from '@/components/EventTimeline.vue'
import Icon from '@/components/Icon.vue'
import ReasonDialog from '@/components/ReasonDialog.vue'
import RevocationProgress from '@/components/RevocationProgress.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { severityLabel, severityTone } from '@/lib/labels'

const route = useRoute()
const id = computed(() => String(route.params.id))
const detail = useLoad(() => api.incident(id.value), { watch: id, poll: 10_000 })

const inc = computed(() => detail.data.value?.incident)
const isOpen = computed(() => !!inc.value && !inc.value.closedAt)
const frozen = computed(() => !!detail.data.value?.serviceFrozen)
const isOperator = session.hasRole(ROLE.operator)
const canClose = session.hasRole(ROLE.operator, ROLE.reviewer)
const followed = ref<{ epoch: number; subject: string } | null>(null)

// ---- containment ---------------------------------------------------------------
type Measure = 'freeze-service' | 'unfreeze-service' | 'end-sessions'
const measure = ref<Measure | null>(null)
const containing = useAction()
const measureText: Record<Measure, { title: string; confirm: string; lead: string; danger: boolean }> = {
  'freeze-service': { title: 'Zamrzni servis', confirm: 'Zamrzni servis', lead: 'Sve sesije servisa se prekidaju, a novi zahtevi se odbijaju dok se servis ne odmrzne.', danger: true },
  'unfreeze-service': { title: 'Odmrzni servis', confirm: 'Odmrzni servis', lead: 'Servis ponovo prima zahteve po važećoj politici. Prekinute sesije se ne vraćaju: korisnici otvaraju nove.', danger: false },
  'end-sessions': { title: 'Prekini sesije servisa', confirm: 'Prekini sesije', lead: 'Sve aktivne sesije servisa se prekidaju. Servis ostaje dostupan za nove zahteve.', danger: true },
}
async function contain(payload: { reason: string }) {
  const m = measure.value
  const i = inc.value
  if (!m || !i) return
  const r = await containing.run(() => api.contain(i.id, { action: m, service: i.service, reason: payload.reason }))
  if (r) {
    measure.value = null
    if (m !== 'unfreeze-service') followed.value = { epoch: r.epoch, subject: r.service }
    const ended = r.endedSessions?.length ?? 0
    toast.ok(m === 'unfreeze-service' ? `Servis ${r.service} je odmrznut` : m === 'freeze-service' ? `Servis ${r.service} je zamrznut` : `Sesije servisa ${r.service} su prekinute`, m === 'unfreeze-service' ? undefined : `Prekinuto: ${count(ended, 'sesija', 'sesije', 'sesija')}.`)
    await detail.reload()
  }
}

// ---- revoke a subject, on this incident -------------------------------------------
const subjectOpen = ref(false)
const subject = ref('')
const revoking = useAction()
async function revokeSubject(payload: { reason: string }) {
  const who = subject.value.trim()
  const i = inc.value
  if (!who || !i) return
  const r = await revoking.run(() => api.revokeSubject(who, payload.reason, i.id))
  if (r) {
    subjectOpen.value = false
    subject.value = ''
    followed.value = { epoch: r.epoch, subject: who }
    toast.ok(`Pristup za ${who} je opozvan`)
    await detail.reload()
  }
}

// ---- close ----------------------------------------------------------------------
const closeOpen = ref(false)
const summary = ref('')
const recovered = ref('')
const closing = useAction()
async function closeIncident() {
  const i = inc.value
  if (!i) return
  const steps = recovered.value
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)
  const r = await closing.run(() => api.closeIncident(i.id, { summary: summary.value.trim(), recovered: steps }))
  if (r) {
    closeOpen.value = false
    toast.ok('Incident je zatvoren')
    await detail.reload()
  }
}
</script>

<template>
  <div class="page">
    <RouterLink to="/incidenti" class="back-link"><Icon name="arrow-right" />Centar za incidente</RouterLink>

    <DataState :loading="detail.loading.value" :error="detail.error.value" :rows="6" @retry="detail.reload()">
      <template v-if="inc && detail.data.value">
        <header class="page-head">
          <div>
            <div class="page-title-row">
              <h1>{{ inc.title }}</h1>
              <StatusBadge :tone="severityTone(inc.severity)">{{ severityLabel(inc.severity) }}</StatusBadge>
              <StatusBadge :tone="isOpen ? 'warn' : 'neutral'">{{ isOpen ? 'Otvoren' : 'Zatvoren' }}</StatusBadge>
            </div>
            <p class="lead">
              <template v-if="inc.service">Servis {{ inc.service }} · </template>otvorio {{ inc.openedBy }}, <TimeText :at="inc.openedAt" mode="datetime" />
              <template v-if="inc.closedAt"> · zatvorio {{ inc.closedBy }}, <TimeText :at="inc.closedAt" mode="datetime" /></template>
            </p>
          </div>
          <button v-if="isOpen && canClose" type="button" class="btn" @click="closeOpen = true"><Icon name="check" />Zatvori incident</button>
        </header>

        <div v-if="frozen" class="callout is-danger" role="status">
          <Icon name="snow" />
          <div><strong>Servis {{ inc.service }} je zamrznut.</strong> Svi novi zahtevi se odbijaju dok ga operater ne odmrzne.</div>
        </div>
        <RevocationProgress v-if="followed" :epoch="followed.epoch" :subject="followed.subject" />

        <div class="grid cols-main">
          <section class="card">
            <header class="card-head">
              <div>
                <h2>Tok incidenta</h2>
                <div class="sub">Mere i događaji vezani za incident, iz revizionog traga.</div>
              </div>
            </header>
            <div v-if="detail.data.value.timeline.length" class="card-body">
              <EventTimeline :events="detail.data.value.timeline" />
            </div>
            <div v-else class="state compact"><p>Za ovaj incident još nema zabeleženih događaja.</p></div>
          </section>

          <div class="stack stack-lg">
            <section v-if="isOpen" class="card">
              <header class="card-head">
                <div>
                  <h2>Mere izolacije</h2>
                  <div class="sub">Svaka mera traži razlog i ostaje na toku incidenta.</div>
                </div>
              </header>
              <div v-if="!isOperator" class="card-body"><p class="muted small">Mere izolacije sprovodi operater.</p></div>
              <ul v-else class="measures">
                <li v-if="inc.service && !frozen">
                  <div class="grow">
                    <div class="m-title">Zamrzni servis {{ inc.service }}</div>
                    <div class="m-sub">Prekida sesije i odbija nove zahteve.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="measure = 'freeze-service'"><Icon name="snow" />Zamrzni</button>
                </li>
                <li v-if="inc.service && frozen">
                  <div class="grow">
                    <div class="m-title">Odmrzni servis {{ inc.service }}</div>
                    <div class="m-sub">Vraća redovan rad po važećoj politici.</div>
                  </div>
                  <button type="button" class="btn btn-sm" @click="measure = 'unfreeze-service'">Odmrzni</button>
                </li>
                <li v-if="inc.service && !frozen">
                  <div class="grow">
                    <div class="m-title">Prekini sesije servisa</div>
                    <div class="m-sub">Servis ostaje dostupan za nove zahteve.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="measure = 'end-sessions'"><Icon name="ban" />Prekini</button>
                </li>
                <li>
                  <div class="grow">
                    <div class="m-title">Opozovi nalog</div>
                    <div class="m-sub">Prekida sve što je izdato jednom nalogu.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="subjectOpen = true"><Icon name="ban" />Opozovi</button>
                </li>
                <li v-if="!inc.service" class="muted small">Incident nije vezan za servis, pa zamrzavanje i prekid sesija nisu ponuđeni.</li>
              </ul>
            </section>

            <section v-if="inc.closedAt" class="card">
              <header class="card-head"><h2>Zaključak</h2></header>
              <div class="card-body stack">
                <p class="small">{{ inc.summary || 'Incident je zatvoren bez zaključka.' }}</p>
                <div v-if="inc.recovered?.length" class="stack stack-sm">
                  <span class="label">Vraćeno u redovan rad</span>
                  <ul class="recovered">
                    <li v-for="r in inc.recovered" :key="r"><Icon name="check" />{{ r }}</li>
                  </ul>
                </div>
              </div>
            </section>

            <section class="card">
              <header class="card-head"><h2>O incidentu</h2></header>
              <div class="card-body">
                <dl class="kv">
                  <dt>Oznaka</dt>
                  <dd class="mono">{{ inc.id }}</dd>
                  <dt>Servis</dt>
                  <dd>
                    <RouterLink v-if="inc.service" :to="`/kompromitacija/${encodeURIComponent(inc.service)}`">{{ inc.service }}</RouterLink>
                    <span v-else class="muted">—</span>
                  </dd>
                  <dt>Otvorio</dt>
                  <dd><Who :subject="inc.openedBy" /></dd>
                  <dt>Događaja na toku</dt>
                  <dd>{{ detail.data.value.timeline.length }}</dd>
                </dl>
              </div>
            </section>
          </div>
        </div>

        <ReasonDialog
          :open="!!measure"
          :title="measure ? measureText[measure].title : ''"
          :confirm-label="measure ? measureText[measure].confirm : ''"
          :danger="measure ? measureText[measure].danger : false"
          :busy="containing.busy.value"
          :error="containing.error.value"
          @close="measure = null"
          @submit="contain"
        >
          <p v-if="measure" class="small">{{ measureText[measure].lead }}</p>
        </ReasonDialog>

        <ReasonDialog :open="subjectOpen" title="Opozovi nalog" confirm-label="Opozovi nalog" danger :busy="revoking.busy.value" :error="revoking.error.value" placeholder="Zašto se nalogu ukida pristup" @close="subjectOpen = false" @submit="revokeSubject">
          <label class="field">
            <span class="label">Nalog</span>
            <input v-model="subject" class="input" required placeholder="oznaka naloga kod provajdera identiteta" spellcheck="false" autocomplete="off" />
          </label>
        </ReasonDialog>

        <AppDialog :open="closeOpen" title="Zatvori incident" @close="closeOpen = false">
          <form @submit.prevent="closeIncident">
            <div class="dialog-body">
              <div v-if="frozen" class="callout is-warn"><Icon name="snow" /><div>Servis {{ inc.service }} je još zamrznut. Zatvaranje incidenta ga ne odmrzava.</div></div>
              <label class="field">
                <span class="label">Zaključak</span>
                <textarea v-model="summary" class="textarea" rows="3" required placeholder="Šta se desilo i kako je rešeno" />
              </label>
              <label class="field">
                <span class="label">Šta je vraćeno u redovan rad <span class="optional">(jedna stavka po redu)</span></span>
                <textarea v-model="recovered" class="textarea" rows="3" placeholder="npr. orders-db odmrznut" />
              </label>
              <ErrorNote :error="closing.error.value" />
            </div>
            <footer class="dialog-foot">
              <button type="button" class="btn" @click="closeOpen = false">Odustani</button>
              <button type="submit" class="btn btn-primary" :disabled="closing.busy.value || !summary.trim()"><span v-if="closing.busy.value" class="spinner" />Zatvori incident</button>
            </footer>
          </form>
        </AppDialog>
      </template>
    </DataState>
  </div>
</template>

<style scoped>
.measures {
  display: flex;
  flex-direction: column;
}
.measures li {
  display: flex;
  align-items: center;
  gap: var(--s3);
  padding: var(--s3) var(--s5);
}
.measures li + li {
  border-top: 1px solid var(--border);
}
.m-title {
  font-weight: 600;
  font-size: var(--text-sm);
}
.m-sub {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.recovered {
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: var(--text-sm);
}
.recovered li {
  display: flex;
  gap: 8px;
  align-items: center;
}
.recovered .icon {
  color: var(--ok);
}
</style>
