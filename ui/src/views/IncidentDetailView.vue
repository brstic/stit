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
  'freeze-service': { title: 'Freeze service', confirm: 'Freeze service', lead: 'All sessions of the service are ended, and new requests are denied until the service is unfrozen.', danger: true },
  'unfreeze-service': { title: 'Unfreeze service', confirm: 'Unfreeze service', lead: 'The service accepts requests again under the current policy. Ended sessions are not restored: users open new ones.', danger: false },
  'end-sessions': { title: 'End service sessions', confirm: 'End sessions', lead: 'All active sessions of the service are ended. The service remains available for new requests.', danger: true },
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
    toast.ok(m === 'unfreeze-service' ? `Service ${r.service} unfrozen` : m === 'freeze-service' ? `Service ${r.service} frozen` : `Sessions of service ${r.service} ended`, m === 'unfreeze-service' ? undefined : `Ended: ${count(ended, 'session', 'sessions')}.`)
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
    toast.ok(`Access for ${who} revoked`)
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
    toast.ok('Incident closed')
    await detail.reload()
  }
}
</script>

<template>
  <div class="page">
    <RouterLink to="/incidents" class="back-link"><Icon name="arrow-right" />Incident center</RouterLink>

    <DataState :loading="detail.loading.value" :error="detail.error.value" :rows="6" @retry="detail.reload()">
      <template v-if="inc && detail.data.value">
        <header class="page-head">
          <div>
            <div class="page-title-row">
              <h1>{{ inc.title }}</h1>
              <StatusBadge :tone="severityTone(inc.severity)">{{ severityLabel(inc.severity) }}</StatusBadge>
              <StatusBadge :tone="isOpen ? 'warn' : 'neutral'">{{ isOpen ? 'Open' : 'Closed' }}</StatusBadge>
            </div>
            <p class="lead">
              <template v-if="inc.service">Service {{ inc.service }} · </template>opened by {{ inc.openedBy }}, <TimeText :at="inc.openedAt" mode="datetime" />
              <template v-if="inc.closedAt"> · closed by {{ inc.closedBy }}, <TimeText :at="inc.closedAt" mode="datetime" /></template>
            </p>
          </div>
          <button v-if="isOpen && canClose" type="button" class="btn" @click="closeOpen = true"><Icon name="check" />Close incident</button>
        </header>

        <div v-if="frozen" class="callout is-danger" role="status">
          <Icon name="snow" />
          <div><strong>Service {{ inc.service }} is frozen.</strong> All new requests are denied until an operator unfreezes it.</div>
        </div>
        <RevocationProgress v-if="followed" :epoch="followed.epoch" :subject="followed.subject" />

        <div class="grid cols-main">
          <section class="card">
            <header class="card-head">
              <div>
                <h2>Incident timeline</h2>
                <div class="sub">Actions and events tied to the incident, from the audit trail.</div>
              </div>
            </header>
            <div v-if="detail.data.value.timeline.length" class="card-body">
              <EventTimeline :events="detail.data.value.timeline" />
            </div>
            <div v-else class="state compact"><p>No events have been recorded for this incident yet.</p></div>
          </section>

          <div class="stack stack-lg">
            <section v-if="isOpen" class="card">
              <header class="card-head">
                <div>
                  <h2>Containment actions</h2>
                  <div class="sub">Every action requires a reason and stays on the incident timeline.</div>
                </div>
              </header>
              <div v-if="!isOperator" class="card-body"><p class="muted small">Containment actions are carried out by an operator.</p></div>
              <ul v-else class="measures">
                <li v-if="inc.service && !frozen">
                  <div class="grow">
                    <div class="m-title">Freeze service {{ inc.service }}</div>
                    <div class="m-sub">Ends sessions and denies new requests.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="measure = 'freeze-service'"><Icon name="snow" />Freeze</button>
                </li>
                <li v-if="inc.service && frozen">
                  <div class="grow">
                    <div class="m-title">Unfreeze service {{ inc.service }}</div>
                    <div class="m-sub">Restores normal operation under the current policy.</div>
                  </div>
                  <button type="button" class="btn btn-sm" @click="measure = 'unfreeze-service'">Unfreeze</button>
                </li>
                <li v-if="inc.service && !frozen">
                  <div class="grow">
                    <div class="m-title">End service sessions</div>
                    <div class="m-sub">The service remains available for new requests.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="measure = 'end-sessions'"><Icon name="ban" />End</button>
                </li>
                <li>
                  <div class="grow">
                    <div class="m-title">Revoke account</div>
                    <div class="m-sub">Ends everything issued to one account.</div>
                  </div>
                  <button type="button" class="btn btn-danger-quiet btn-sm" @click="subjectOpen = true"><Icon name="ban" />Revoke</button>
                </li>
                <li v-if="!inc.service" class="muted small">The incident is not tied to a service, so freezing and ending sessions are not offered.</li>
              </ul>
            </section>

            <section v-if="inc.closedAt" class="card">
              <header class="card-head"><h2>Conclusion</h2></header>
              <div class="card-body stack">
                <p class="small">{{ inc.summary || 'The incident was closed without a conclusion.' }}</p>
                <div v-if="inc.recovered?.length" class="stack stack-sm">
                  <span class="label">Restored to normal operation</span>
                  <ul class="recovered">
                    <li v-for="r in inc.recovered" :key="r"><Icon name="check" />{{ r }}</li>
                  </ul>
                </div>
              </div>
            </section>

            <section class="card">
              <header class="card-head"><h2>About the incident</h2></header>
              <div class="card-body">
                <dl class="kv">
                  <dt>ID</dt>
                  <dd class="mono">{{ inc.id }}</dd>
                  <dt>Service</dt>
                  <dd>
                    <RouterLink v-if="inc.service" :to="`/exposure/${encodeURIComponent(inc.service)}`">{{ inc.service }}</RouterLink>
                    <span v-else class="muted">—</span>
                  </dd>
                  <dt>Opened by</dt>
                  <dd><Who :subject="inc.openedBy" /></dd>
                  <dt>Events on the timeline</dt>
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

        <ReasonDialog :open="subjectOpen" title="Revoke account" confirm-label="Revoke account" danger :busy="revoking.busy.value" :error="revoking.error.value" placeholder="Why the account's access is being revoked" @close="subjectOpen = false" @submit="revokeSubject">
          <label class="field">
            <span class="label">Account</span>
            <input v-model="subject" class="input" required placeholder="account subject at the identity provider" spellcheck="false" autocomplete="off" />
          </label>
        </ReasonDialog>

        <AppDialog :open="closeOpen" title="Close incident" @close="closeOpen = false">
          <form @submit.prevent="closeIncident">
            <div class="dialog-body">
              <div v-if="frozen" class="callout is-warn"><Icon name="snow" /><div>Service {{ inc.service }} is still frozen. Closing the incident does not unfreeze it.</div></div>
              <label class="field">
                <span class="label">Conclusion</span>
                <textarea v-model="summary" class="textarea" rows="3" required placeholder="What happened and how it was resolved" />
              </label>
              <label class="field">
                <span class="label">What was restored to normal operation <span class="optional">(one item per line)</span></span>
                <textarea v-model="recovered" class="textarea" rows="3" placeholder="e.g. orders-db unfrozen" />
              </label>
              <ErrorNote :error="closing.error.value" />
            </div>
            <footer class="dialog-foot">
              <button type="button" class="btn" @click="closeOpen = false">Cancel</button>
              <button type="submit" class="btn btn-primary" :disabled="closing.busy.value || !summary.trim()"><span v-if="closing.busy.value" class="spinner" />Close incident</button>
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
