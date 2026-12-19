<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import type { Session } from '@/api/types'
import { ADMIN_ROLES, api, ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import Icon from '@/components/Icon.vue'
import ReasonDialog from '@/components/ReasonDialog.vue'
import RevocationProgress from '@/components/RevocationProgress.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { now, toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { count, fmtSpan, toDate } from '@/lib/format'
import { sessionStateLabel, sessionStateTone } from '@/lib/labels'

const filter = ref<'' | 'active' | 'expired' | 'revoked'>('')
const sessions = useLoad(() => api.sessions(filter.value || undefined), { watch: filter, poll: 10_000 })
const isAdmin = session.hasRole(...ADMIN_ROLES)
const incidents = useLoad(() => api.incidents(), { immediate: isAdmin })
const openIncidents = computed(() => (incidents.data.value?.incidents ?? []).filter((i) => !i.closedAt))

const list = computed(() => sessions.data.value?.sessions ?? [])
const seesAll = session.hasRole(ROLE.operator, ROLE.auditor, ROLE.reviewer)
const me = session.state.me?.subject
const canRevoke = (s: Session) => s.state === 'active' && (s.subject === me || session.hasRole(ROLE.operator))

function remaining(s: Session): string {
  const end = toDate(s.expiresAt)
  if (!end) return '—'
  const left = (end.getTime() - now.value) / 1000
  return left > 0 ? `${fmtSpan(left)} left` : 'expired'
}
function length(s: Session): number {
  const a = toDate(s.startedAt)
  const b = toDate(s.expiresAt)
  return a && b ? (b.getTime() - a.getTime()) / 1000 : 0
}
function leftShare(s: Session): number {
  const end = toDate(s.expiresAt)
  const total = length(s)
  if (!end || !total) return 0
  return Math.max(0, Math.min(100, ((end.getTime() - now.value) / 1000 / total) * 100))
}
// The purpose of an emergency session is its stated reason.
const purposeOf = (s: Session) => (s.purpose ?? '').replace(/^break-glass:\s*/, '')

const target = ref<Session | null>(null)
const revoking = useAction()
const lastEpoch = ref<{ epoch: number; subject: string } | null>(null)
async function revoke(payload: { reason: string; incident: string }) {
  const s = target.value
  if (!s) return
  const r = await revoking.run(() => api.revokeSession(s.id, payload.reason, payload.incident))
  if (r) {
    target.value = null
    lastEpoch.value = { epoch: r.epoch, subject: `${s.subject} → ${s.service}` }
    toast.ok('Session revoked', 'The revocation is propagating to instances; follow the confirmations on this page.')
    await sessions.reload()
  }
}
</script>

<template>
  <div class="stack stack-lg">
    <RevocationProgress v-if="lastEpoch" :epoch="lastEpoch.epoch" :subject="lastEpoch.subject" />

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Sessions</h2>
          <div class="sub">
            {{ count(list.length, 'session', 'sessions') }}<template v-if="!seesAll"> · only your sessions are shown</template>
          </div>
        </div>
        <div class="seg" role="group" aria-label="Session state">
          <button type="button" :aria-pressed="filter === ''" @click="filter = ''">All</button>
          <button type="button" :aria-pressed="filter === 'active'" @click="filter = 'active'">Active</button>
          <button type="button" :aria-pressed="filter === 'expired'" @click="filter = 'expired'">Expired</button>
          <button type="button" :aria-pressed="filter === 'revoked'" @click="filter = 'revoked'">Revoked</button>
        </div>
      </header>
      <DataState :loading="sessions.loading.value" :error="sessions.error.value" :empty="list.length === 0" :rows="5" icon="key" empty-title="No sessions" :empty-text="filter ? 'No session is in the selected state.' : 'No session has been opened in this environment yet.'" @retry="sessions.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Who</th>
                <th>Service</th>
                <th>Purpose and rule</th>
                <th>Started</th>
                <th>Duration</th>
                <th>State</th>
                <th><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in list" :key="s.id">
                <td><Who :subject="s.subject" /></td>
                <td class="nowrap">
                  <div class="cell-main">{{ s.service }}</div>
                  <div class="cell-sub">{{ s.site }}</div>
                </td>
                <td class="purpose">
                  <div class="row row-tight">
                    <span v-if="s.breakGlass" class="tag is-danger"><Icon name="zap" />Break-glass access</span>
                    <span v-if="s.critical" class="tag">Critical service</span>
                  </div>
                  <div>{{ purposeOf(s) || '—' }}</div>
                  <div class="cell-sub">rule <span class="mono">{{ s.policy }}</span><template v-if="s.incident"> · <RouterLink :to="`/incidents/${s.incident}`">incident</RouterLink></template></div>
                </td>
                <td class="nowrap"><TimeText :at="s.startedAt" mode="datetime" /></td>
                <td class="life">
                  <template v-if="s.state === 'active'">
                    <div class="nowrap">{{ remaining(s) }}</div>
                    <span class="meter" aria-hidden="true"><i :style="{ width: `${leftShare(s)}%` }" /></span>
                  </template>
                  <template v-else>
                    <div class="nowrap muted">{{ fmtSpan(length(s)) }}</div>
                  </template>
                </td>
                <td>
                  <StatusBadge :tone="sessionStateTone(s.state)">{{ sessionStateLabel(s.state) }}</StatusBadge>
                  <div v-if="s.state === 'revoked'" class="cell-sub">
                    <template v-if="s.revokedBy">{{ s.revokedBy }} · </template><TimeText :at="s.revokedAt" />
                    <div v-if="s.reason">{{ s.reason }}</div>
                  </div>
                </td>
                <td class="actions">
                  <button v-if="canRevoke(s)" type="button" class="btn btn-danger-quiet btn-sm" @click="target = s"><Icon name="ban" />Revoke</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </DataState>
    </section>

    <ReasonDialog
      :open="!!target"
      title="Revoke session"
      confirm-label="Revoke session"
      danger
      :busy="revoking.busy.value"
      :error="revoking.error.value"
      :incidents="isAdmin ? openIncidents : undefined"
      placeholder="Why access is being ended"
      @close="target = null"
      @submit="revoke"
    >
      <dl v-if="target" class="kv">
        <dt>Who</dt>
        <dd>{{ target.subject }}</dd>
        <dt>Service</dt>
        <dd>{{ target.service }}</dd>
        <dt>Expires</dt>
        <dd>{{ remaining(target) }}</dd>
      </dl>
      <p class="small">Open connections are closed once the instances confirm the revocation. The user can request a new session if the policy still allows it.</p>
    </ReasonDialog>
  </div>
</template>

<style scoped>
.purpose {
  max-width: 340px;
}
.purpose .row {
  margin-bottom: 4px;
}
.purpose .row:empty {
  display: none;
}
.tag .icon {
  width: 11px;
  height: 11px;
}
.life {
  min-width: 110px;
}
.life .meter {
  margin-top: 6px;
  height: 4px;
}
</style>
