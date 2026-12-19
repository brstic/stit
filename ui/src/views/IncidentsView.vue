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
    await router.push(`/incidents/${r.id}`)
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
    toast.ok(`Access for ${who} revoked`, 'All sessions of this account are being ended; no new ones are issued until it signs in again.')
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
    toast.ok(`Service ${r.service} frozen`, `Sessions ended: ${r.endedSessions?.length ?? 0}. New access is denied until the service is unfrozen.`)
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
    followed.value = { epoch: r.epoch, subject: 'reconciliation' }
    toast.ok('State reconciled', 'Everything issued earlier is no longer valid; users sign in again.')
    await Promise.all([recovery.reload(), revocations.reload()])
  }
}
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Incident center</h1>
        <p class="lead">Cutting off access, isolating services and the trail of what happened — in one place, with a reason for every action.</p>
      </div>
      <button v-if="canOpen" type="button" class="btn btn-primary" @click="newOpen = true"><Icon name="plus" />Open incident</button>
    </header>

    <div v-if="recovery.data.value && !recovery.data.value.consistent && recovery.data.value.recovery" class="callout is-danger" role="alert">
      <Icon name="alert" />
      <div class="grow stack stack-sm">
        <div>
          <strong>The control plane holds an older state than the one it published.</strong>
          Instance {{ recovery.data.value.recovery.instance }} reported revocation epoch {{ recovery.data.value.recovery.reported }}, but the database knows only {{ recovery.data.value.recovery.held }} (detected <TimeText :at="recovery.data.value.recovery.detectedAt" />). Until the state is reconciled, no new access, tasks or releases are issued.
        </div>
        <div v-if="isOperator"><button type="button" class="btn btn-danger btn-sm" @click="reconcileOpen = true">Reconcile state</button></div>
      </div>
    </div>

    <RevocationProgress v-if="followed" :epoch="followed.epoch" :subject="followed.subject" />

    <section aria-labelledby="measures">
      <h2 id="measures" class="section-title">Emergency actions</h2>
      <div class="measures">
        <div class="measure">
          <span class="measure-icon"><Icon name="ban" /></span>
          <div class="grow">
            <h3>Revoke account</h3>
            <p>Ends all sessions of one account and everything issued on its behalf.</p>
          </div>
          <button v-if="isOperator" type="button" class="btn btn-danger-quiet btn-sm" @click="subjectOpen = true">Revoke account</button>
          <span v-else class="muted small">Operator only</span>
        </div>
        <div class="measure">
          <span class="measure-icon"><Icon name="key" /></span>
          <div class="grow">
            <h3>Revoke session</h3>
            <p>Ends one session; other sessions of the same account remain.</p>
          </div>
          <RouterLink :to="{ path: '/access/sessions' }" class="btn btn-sm">Choose a session</RouterLink>
        </div>
        <div class="measure">
          <span class="measure-icon"><Icon name="snow" /></span>
          <div class="grow">
            <h3>Freeze service</h3>
            <p>Ends all sessions of the service and denies new ones until it is unfrozen. Done through an incident.</p>
          </div>
          <button v-if="isOperator" type="button" class="btn btn-danger-quiet btn-sm" :disabled="open.length === 0" :title="open.length === 0 ? 'Open an incident first' : undefined" @click="startFreeze">Freeze service</button>
          <span v-else class="muted small">Operator only</span>
        </div>
      </div>
    </section>

    <div class="grid overview" :class="{ 'with-chain': canAudit }">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Incidents</h2>
            <div class="sub">{{ count(open.length, 'open', 'open') }} · {{ count(closed.length, 'closed', 'closed') }}</div>
          </div>
        </header>
        <DataState :loading="incidents.loading.value" :error="incidents.error.value" :empty="!incidents.data.value?.incidents.length" icon="incident" empty-title="No incidents" empty-text="An incident is opened by an operator or security reviewer; containment actions are then tied to it." @retry="incidents.reload()">
          <ul class="incidents">
            <li v-for="i in [...open, ...closed]" :key="i.id">
              <RouterLink :to="`/incidents/${i.id}`" class="incident">
                <span class="state-dot" :class="{ open: !i.closedAt }" aria-hidden="true" />
                <span class="grow">
                  <span class="incident-title">{{ i.title }}</span>
                  <span class="incident-sub">
                    <template v-if="i.service">{{ i.service }} · </template>opened by {{ i.openedBy }} <TimeText :at="i.openedAt" />
                    <template v-if="i.closedAt"> · closed <TimeText :at="i.closedAt" /></template>
                  </span>
                </span>
                <StatusBadge :tone="severityTone(i.severity)">{{ severityLabel(i.severity) }}</StatusBadge>
                <StatusBadge :tone="i.closedAt ? 'neutral' : 'warn'">{{ i.closedAt ? 'Closed' : 'Open' }}</StatusBadge>
                <Icon name="chevron-right" />
              </RouterLink>
            </li>
          </ul>
        </DataState>
      </section>

      <section class="card">
        <header class="card-head">
          <div>
            <h2>Revocation propagation</h2>
            <div class="sub">A revocation takes effect only once the instances confirm it.</div>
          </div>
        </header>
        <DataState :loading="revocations.loading.value" :error="revocations.error.value" compact :rows="2" @retry="revocations.reload()">
          <div v-if="rv" class="card-body stack">
            <div class="row">
              <StatusBadge v-if="rv.complete" tone="ok" icon="check">Epoch {{ rv.epoch }} confirmed by all instances</StatusBadge>
              <StatusBadge v-else tone="warn">Epoch {{ rv.epoch }}: {{ rv.confirmed.length }} / {{ rvTotal }}</StatusBadge>
            </div>
            <span class="meter" :class="{ 'is-warn': !rv.complete }" role="img" :aria-label="`${rv.confirmed.length} of ${rvTotal} instances confirmed`"><i :style="{ width: `${rvTotal ? (rv.confirmed.length / rvTotal) * 100 : 0}%` }" /></span>
            <p v-if="rv.pending.length" class="small">Not confirmed: <strong>{{ rv.pending.join(', ') }}</strong></p>
            <dl class="kv">
              <dt>Sessions revoked</dt>
              <dd>{{ rv.revoked.sessions }}</dd>
              <dt>Accounts revoked</dt>
              <dd>{{ rv.revoked.subjects }}</dd>
              <dt>Grants and keys</dt>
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
            <h2>Audit trail search</h2>
            <div class="sub">Starts with denied requests; change the filters to see everything.</div>
          </div>
          <RouterLink to="/audit" class="btn btn-ghost btn-sm">Full trail<Icon name="chevron-right" /></RouterLink>
        </header>
        <AuditExplorer :initial="{ outcome: 'deny' }" :page-size="12" compact />
      </section>
    </div>

    <AppDialog :open="newOpen" title="Open incident" @close="newOpen = false">
      <form @submit.prevent="openIncident">
        <div class="dialog-body">
          <label class="field">
            <span class="label">Title</span>
            <input v-model="form.title" class="input" required placeholder="What was observed" autofocus />
          </label>
          <div class="form-grid">
            <label class="field">
              <span class="label">Service <span class="optional">(optional)</span></span>
              <select v-model="form.service" class="select">
                <option value="">Not tied to a service</option>
                <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
            </label>
            <label class="field">
              <span class="label">Severity</span>
              <select v-model="form.severity" class="select">
                <option v-for="s in ['critical', 'high', 'medium', 'low']" :key="s" :value="s">{{ severityLabel(s) }}</option>
              </select>
            </label>
          </div>
          <ErrorNote :error="opening.error.value" />
        </div>
        <footer class="dialog-foot">
          <button type="button" class="btn" @click="newOpen = false">Cancel</button>
          <button type="submit" class="btn btn-primary" :disabled="opening.busy.value || !form.title.trim()"><span v-if="opening.busy.value" class="spinner" />Open incident</button>
        </footer>
      </form>
    </AppDialog>

    <ReasonDialog :open="subjectOpen" title="Revoke account" confirm-label="Revoke account" danger :busy="revoking.busy.value" :error="revoking.error.value" :incidents="open" placeholder="Why the account's access is being revoked" @close="subjectOpen = false" @submit="revokeSubject">
      <label class="field">
        <span class="label">Account</span>
        <input v-model="subject" class="input" required placeholder="account subject at the identity provider" spellcheck="false" autocomplete="off" />
        <span class="hint">The control plane does not list accounts; copy the subject from a session or from the trail.</span>
      </label>
    </ReasonDialog>

    <ReasonDialog :open="freezeOpen" title="Freeze service" confirm-label="Freeze service" danger :busy="freezing.busy.value" :error="freezing.error.value" placeholder="Why the service is being isolated" @close="freezeOpen = false" @submit="freezeService">
      <div class="form-grid">
        <label class="field">
          <span class="label">Service</span>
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
      <p class="small">All sessions of the service are ended, and new requests are denied until an operator unfreezes the service on the incident page.</p>
    </ReasonDialog>

    <ReasonDialog :open="reconcileOpen" title="Reconcile state after recovery" confirm-label="Invalidate everything issued and reconcile" danger :busy="reconciling.busy.value" :error="reconciling.error.value" :incidents="open" @close="reconcileOpen = false" @submit="reconcile">
      <p class="small">The database no longer knows who was revoked. Reconciliation therefore invalidates everything issued so far, for all accounts in the organization: everyone signs in again, and whatever was revoked earlier stays revoked.</p>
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
