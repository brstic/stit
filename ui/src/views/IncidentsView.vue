<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { api, AUDIT_ROLES, ROLE, session } from '@/auth/session'
import AppDialog from '@/components/AppDialog.vue'
import AuditExplorer from '@/components/AuditExplorer.vue'
import ChainStatus from '@/components/ChainStatus.vue'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import Icon from '@/components/Icon.vue'
import ReasonDialog from '@/components/ReasonDialog.vue'
import RevocationProgress from '@/components/RevocationProgress.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { severityLabel, severityTone } from '@/lib/labels'

const router = useRouter()
const isOperator = session.hasRole(ROLE.operator)
const canOpen = session.hasRole(ROLE.operator, ROLE.reviewer)
const canAudit = session.hasRole(...AUDIT_ROLES)

const incidents = useLoad(() => api.incidents(), { poll: 15_000 })
const revocations = useLoad(() => api.revocations(), { poll: 10_000 })
const recovery = useLoad(() => api.recovery(), { poll: 30_000 })
const services = useLoad(() => api.services())

const open = computed(() => (incidents.data.value?.incidents ?? []).filter((i) => !i.closedAt))
const closed = computed(() => (incidents.data.value?.incidents ?? []).filter((i) => i.closedAt))
const rv = computed(() => revocations.data.value)
const rvTotal = computed(() => (rv.value ? rv.value.confirmed.length + rv.value.pending.length : 0))
const followed = ref<{ epoch: number; subject: string } | null>(null)

// ---- open an incident ---------------------------------------------------------
const newOpen = ref(false)
const form = reactive({ title: '', service: '', severity: 'high' })
const opening = useAction()
async function openIncident() {
  const r = await opening.run(() => api.openIncident({ title: form.title.trim(), service: form.service || undefined, severity: form.severity }))
  if (r) {
    newOpen.value = false
    Object.assign(form, { title: '', service: '', severity: 'high' })
    await router.push(`/incidenti/${r.id}`)
  }
}

// ---- revoke a subject ----------------------------------------------------------
const subjectOpen = ref(false)
const subject = ref('')
const revoking = useAction()
async function revokeSubject(payload: { reason: string; incident: string }) {
  const who = subject.value.trim()
  if (!who) return
  const r = await revoking.run(() => api.revokeSubject(who, payload.reason, payload.incident))
  if (r) {
    subjectOpen.value = false
    followed.value = { epoch: r.epoch, subject: who }
    subject.value = ''
    toast.ok(`Pristup za ${who} je opozvan`, 'Sve sesije tog naloga se prekidaju; nove se ne izdaju dok se ponovo ne prijavi.')
    await revocations.reload()
  }
}

// ---- freeze a service ----------------------------------------------------------
const freezeOpen = ref(false)
const freeze = reactive({ service: '', incident: '' })
const freezing = useAction()
function startFreeze() {
  freeze.service = services.data.value?.services[0]?.name ?? ''
  freeze.incident = open.value[0]?.id ?? ''
  freezing.reset()
  freezeOpen.value = true
}
async function freezeService(payload: { reason: string }) {
  if (!freeze.incident || !freeze.service) return
  const r = await freezing.run(() => api.contain(freeze.incident, { action: 'freeze-service', service: freeze.service, reason: payload.reason }))
  if (r) {
    freezeOpen.value = false
    followed.value = { epoch: r.epoch, subject: r.service }
    toast.ok(`Servis ${r.service} je zamrznut`, `Prekinuto sesija: ${r.endedSessions?.length ?? 0}. Novi pristup se odbija dok se servis ne odmrzne.`)
    await Promise.all([revocations.reload(), services.reload()])
  }
}

// ---- reconcile after a restore ---------------------------------------------------
const reconcileOpen = ref(false)
const reconciling = useAction()
async function reconcile(payload: { reason: string; incident: string }) {
  const r = await reconciling.run(() => api.reconcile(payload.reason, payload.incident))
  if (r) {
    reconcileOpen.value = false
    followed.value = { epoch: r.epoch, subject: 'usklađivanje' }
    toast.ok('Stanje je usklađeno', 'Sve ranije izdato više ne važi; korisnici se prijavljuju ponovo.')
    await Promise.all([recovery.reload(), revocations.reload()])
  }
}
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Centar za incidente</h1>
        <p class="lead">Prekid pristupa, izolacija servisa i trag onoga što se desilo — na jednom mestu, sa razlogom uz svaku meru.</p>
      </div>
      <button v-if="canOpen" type="button" class="btn btn-primary" @click="newOpen = true"><Icon name="plus" />Otvori incident</button>
    </header>

    <div v-if="recovery.data.value && !recovery.data.value.consistent && recovery.data.value.recovery" class="callout is-danger" role="alert">
      <Icon name="alert" />
      <div class="grow stack stack-sm">
        <div>
          <strong>Kontrolna ravan drži starije stanje od onog koje je objavila.</strong>
          Instanca {{ recovery.data.value.recovery.instance }} je prijavila epohu opoziva {{ recovery.data.value.recovery.reported }}, a baza zna za {{ recovery.data.value.recovery.held }} (otkriveno <TimeText :at="recovery.data.value.recovery.detectedAt" />). Dok se stanje ne uskladi, ne izdaju se novi pristup, zadaci ni objave.
        </div>
        <div v-if="isOperator"><button type="button" class="btn btn-danger btn-sm" @click="reconcileOpen = true">Uskladi stanje</button></div>
      </div>
    </div>

    <RevocationProgress v-if="followed" :epoch="followed.epoch" :subject="followed.subject" />

    <section aria-labelledby="measures">
      <h2 id="measures" class="section-title">Hitne mere</h2>
      <div class="measures">
        <div class="measure">
          <span class="measure-icon"><Icon name="ban" /></span>
          <div class="grow">
            <h3>Opozovi nalog</h3>
            <p>Prekida sve sesije jednog naloga i sve što je u njegovo ime izdato.</p>
          </div>
          <button v-if="isOperator" type="button" class="btn btn-danger-quiet btn-sm" @click="subjectOpen = true">Opozovi nalog</button>
          <span v-else class="muted small">Radi operater</span>
        </div>
        <div class="measure">
          <span class="measure-icon"><Icon name="key" /></span>
          <div class="grow">
            <h3>Opozovi sesiju</h3>
            <p>Prekida jednu sesiju; ostale sesije istog naloga ostaju.</p>
          </div>
          <RouterLink :to="{ path: '/pristup/sesije' }" class="btn btn-sm">Izaberi sesiju</RouterLink>
        </div>
        <div class="measure">
          <span class="measure-icon"><Icon name="snow" /></span>
          <div class="grow">
            <h3>Zamrzni servis</h3>
            <p>Prekida sve sesije servisa i odbija nove dok se ne odmrzne. Vodi se kroz incident.</p>
          </div>
          <button v-if="isOperator" type="button" class="btn btn-danger-quiet btn-sm" :disabled="open.length === 0" :title="open.length === 0 ? 'Prvo otvorite incident' : undefined" @click="startFreeze">Zamrzni servis</button>
          <span v-else class="muted small">Radi operater</span>
        </div>
      </div>
    </section>

    <div class="grid overview" :class="{ 'with-chain': canAudit }">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Incidenti</h2>
            <div class="sub">{{ count(open.length, 'otvoren', 'otvorena', 'otvorenih') }} · {{ count(closed.length, 'zatvoren', 'zatvorena', 'zatvorenih') }}</div>
          </div>
        </header>
        <DataState :loading="incidents.loading.value" :error="incidents.error.value" :empty="!incidents.data.value?.incidents.length" icon="incident" empty-title="Nema incidenata" empty-text="Incident otvara operater ili bezbednosni pregled; mere izolacije se zatim vezuju za njega." @retry="incidents.reload()">
          <ul class="incidents">
            <li v-for="i in [...open, ...closed]" :key="i.id">
              <RouterLink :to="`/incidenti/${i.id}`" class="incident">
                <span class="state-dot" :class="{ open: !i.closedAt }" aria-hidden="true" />
                <span class="grow">
                  <span class="incident-title">{{ i.title }}</span>
                  <span class="incident-sub">
                    <template v-if="i.service">{{ i.service }} · </template>otvorio {{ i.openedBy }} <TimeText :at="i.openedAt" />
                    <template v-if="i.closedAt"> · zatvoren <TimeText :at="i.closedAt" /></template>
                  </span>
                </span>
                <StatusBadge :tone="severityTone(i.severity)">{{ severityLabel(i.severity) }}</StatusBadge>
                <StatusBadge :tone="i.closedAt ? 'neutral' : 'warn'">{{ i.closedAt ? 'Zatvoren' : 'Otvoren' }}</StatusBadge>
                <Icon name="chevron-right" />
              </RouterLink>
            </li>
          </ul>
        </DataState>
      </section>

      <section class="card">
        <header class="card-head">
          <div>
            <h2>Širenje opoziva</h2>
            <div class="sub">Opoziv važi tek kada ga instance potvrde.</div>
          </div>
        </header>
        <DataState :loading="revocations.loading.value" :error="revocations.error.value" compact :rows="2" @retry="revocations.reload()">
          <div v-if="rv" class="card-body stack">
            <div class="row">
              <StatusBadge v-if="rv.complete" tone="ok" icon="check">Epohu {{ rv.epoch }} potvrdile sve instance</StatusBadge>
              <StatusBadge v-else tone="warn">Epoha {{ rv.epoch }}: {{ rv.confirmed.length }} / {{ rvTotal }}</StatusBadge>
            </div>
            <span class="meter" :class="{ 'is-warn': !rv.complete }" role="img" :aria-label="`Potvrdilo ${rv.confirmed.length} od ${rvTotal} instanci`"><i :style="{ width: `${rvTotal ? (rv.confirmed.length / rvTotal) * 100 : 0}%` }" /></span>
            <p v-if="rv.pending.length" class="small">Nisu potvrdile: <strong>{{ rv.pending.join(', ') }}</strong></p>
            <dl class="kv">
              <dt>Opozvano sesija</dt>
              <dd>{{ rv.revoked.sessions }}</dd>
              <dt>Opozvano naloga</dt>
              <dd>{{ rv.revoked.subjects }}</dd>
              <dt>Dozvola i ključeva</dt>
              <dd>{{ rv.revoked.grants }} · {{ rv.revoked.keys }}</dd>
            </dl>
          </div>
        </DataState>
      </section>
      <ChainStatus v-if="canAudit" />
    </div>

    <div v-if="canAudit">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Pretraga revizionog traga</h2>
            <div class="sub">Polazi od odbijenih zahteva; promenite filtere da vidite sve.</div>
          </div>
          <RouterLink to="/revizija" class="btn btn-ghost btn-sm">Ceo trag<Icon name="chevron-right" /></RouterLink>
        </header>
        <AuditExplorer :initial="{ outcome: 'deny' }" :page-size="12" compact />
      </section>
    </div>

    <AppDialog :open="newOpen" title="Otvori incident" @close="newOpen = false">
      <form @submit.prevent="openIncident">
        <div class="dialog-body">
          <label class="field">
            <span class="label">Naslov</span>
            <input v-model="form.title" class="input" required placeholder="Šta je primećeno" autofocus />
          </label>
          <div class="form-grid">
            <label class="field">
              <span class="label">Servis <span class="optional">(opciono)</span></span>
              <select v-model="form.service" class="select">
                <option value="">Nije vezan za servis</option>
                <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
            </label>
            <label class="field">
              <span class="label">Ozbiljnost</span>
              <select v-model="form.severity" class="select">
                <option v-for="s in ['critical', 'high', 'medium', 'low']" :key="s" :value="s">{{ severityLabel(s) }}</option>
              </select>
            </label>
          </div>
          <ErrorNote :error="opening.error.value" />
        </div>
        <footer class="dialog-foot">
          <button type="button" class="btn" @click="newOpen = false">Odustani</button>
          <button type="submit" class="btn btn-primary" :disabled="opening.busy.value || !form.title.trim()"><span v-if="opening.busy.value" class="spinner" />Otvori incident</button>
        </footer>
      </form>
    </AppDialog>

    <ReasonDialog :open="subjectOpen" title="Opozovi nalog" confirm-label="Opozovi nalog" danger :busy="revoking.busy.value" :error="revoking.error.value" :incidents="open" placeholder="Zašto se nalogu ukida pristup" @close="subjectOpen = false" @submit="revokeSubject">
      <label class="field">
        <span class="label">Nalog</span>
        <input v-model="subject" class="input" required placeholder="oznaka naloga kod provajdera identiteta" spellcheck="false" autocomplete="off" />
        <span class="hint">Kontrolna ravan ne nudi listu naloga; oznaku prepišite iz sesije ili iz traga.</span>
      </label>
    </ReasonDialog>

    <ReasonDialog :open="freezeOpen" title="Zamrzni servis" confirm-label="Zamrzni servis" danger :busy="freezing.busy.value" :error="freezing.error.value" placeholder="Zašto se servis izoluje" @close="freezeOpen = false" @submit="freezeService">
      <div class="form-grid">
        <label class="field">
          <span class="label">Servis</span>
          <select v-model="freeze.service" class="select" required>
            <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}</option>
          </select>
        </label>
        <label class="field">
          <span class="label">Incident</span>
          <select v-model="freeze.incident" class="select" required>
            <option v-for="i in open" :key="i.id" :value="i.id">{{ i.title }}</option>
          </select>
        </label>
      </div>
      <p class="small">Sve sesije servisa se prekidaju, a novi zahtevi se odbijaju dok operater ne odmrzne servis na stranici incidenta.</p>
    </ReasonDialog>

    <ReasonDialog :open="reconcileOpen" title="Uskladi stanje posle oporavka" confirm-label="Poništi sve izdato i uskladi" danger :busy="reconciling.busy.value" :error="reconciling.error.value" :incidents="open" @close="reconcileOpen = false" @submit="reconcile">
      <p class="small">Baza više ne zna ko je bio opozvan. Usklađivanje zato poništava sve što je do sada izdato, za sve naloge organizacije: svi se prijavljuju ponovo, a ono što je ranije opozvano ostaje opozvano.</p>
    </ReasonDialog>
  </div>
</template>

<style scoped>
.section-title {
  font-size: var(--text-xs);
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--text-3);
  margin-bottom: var(--s3);
}
.measures {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--s4);
}
.measure {
  display: flex;
  align-items: flex-start;
  gap: var(--s3);
  padding: var(--s4) var(--s5);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-sm);
  flex-wrap: wrap;
}
.measure-icon {
  width: 36px;
  height: 36px;
  flex: none;
  display: grid;
  place-items: center;
  border-radius: 9px;
  background: var(--danger-bg);
  color: var(--danger);
}
.measure-icon .icon {
  width: 18px;
  height: 18px;
}
.measure .grow {
  flex-basis: 160px;
}
.measure h3 {
  font-size: var(--text-md);
}
.measure p {
  font-size: var(--text-sm);
  color: var(--text-2);
  margin-top: 2px;
  text-wrap: pretty;
}
.measure > .btn,
.measure > .muted {
  margin-left: calc(36px + var(--s3));
}
@media (max-width: 1180px) {
  .measures {
    grid-template-columns: minmax(0, 1fr);
  }
  .measure > .btn,
  .measure > .muted {
    margin-left: 0;
    align-self: center;
  }
}
.overview {
  grid-template-columns: minmax(0, 2fr) minmax(0, 1fr);
  align-items: start;
}
.overview.with-chain {
  grid-template-columns: minmax(0, 1.7fr) minmax(0, 1fr) minmax(0, 1fr);
}
@media (max-width: 1180px) {
  .overview,
  .overview.with-chain {
    grid-template-columns: minmax(0, 1fr);
  }
}
.incidents {
  display: flex;
  flex-direction: column;
}
.incidents li + li {
  border-top: 1px solid var(--border);
}
.incident {
  display: flex;
  align-items: center;
  gap: var(--s3);
  padding: var(--s3) var(--s5);
  color: inherit;
  text-decoration: none;
}
.incident:hover {
  background: var(--surface-2);
  text-decoration: none;
}
.incident:focus-visible {
  outline-offset: -2px;
}
.incident > .icon {
  color: var(--text-3);
}
.state-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--border-strong);
  flex: none;
}
.state-dot.open {
  background: var(--warn);
}
.incident-title {
  display: block;
  font-weight: 600;
  font-size: var(--text-sm);
}
.incident-sub {
  display: block;
  font-size: var(--text-xs);
  color: var(--text-3);
  margin-top: 2px;
}
</style>
