<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import type { BreakGlassResult } from '@/api/types'
import { ADMIN_ROLES, api, ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import Icon from '@/components/Icon.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { useAction, useLoad } from '@/composables/useLoad'
import { sessionStateLabel, sessionStateTone } from '@/lib/labels'

const MIN_REASON = 10
const canOpen = session.hasRole(ROLE.breakGlass)
const isAdmin = session.hasRole(...ADMIN_ROLES)

// The list of services and of incidents is readable only with an
// administrative role; without one the fields take free text.
const services = useLoad(() => api.services(), { immediate: isAdmin })
const incidents = useLoad(() => api.incidents(), { immediate: isAdmin })
const sessions = useLoad(() => api.sessions(), { poll: 10_000 })
const emergency = computed(() => (sessions.data.value?.sessions ?? []).filter((s) => s.breakGlass))
const openIncidents = computed(() => (incidents.data.value?.incidents ?? []).filter((i) => !i.closedAt))

const form = reactive({ service: '', reason: '', minutes: 15, incident: '' })
const opening = useAction()
const result = ref<BreakGlassResult | null>(null)
const valid = computed(() => form.service.trim() !== '' && form.reason.trim().length >= MIN_REASON && form.minutes >= 1 && form.minutes <= 30)

async function open() {
  if (!valid.value) return
  const r = await opening.run(() => api.breakGlass({ service: form.service.trim(), reason: form.reason.trim(), minutes: form.minutes, incident: form.incident.trim() || undefined }))
  if (r) {
    result.value = r
    form.reason = ''
    await sessions.reload()
  }
}
</script>

<template>
  <div class="grid cols-main">
    <div class="stack stack-lg">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Open break-glass access</h2>
            <div class="sub">At most 30 minutes, one service, with a reason and an independent trail.</div>
          </div>
        </header>
        <div v-if="!canOpen" class="card-body">
          <div class="callout">
            <Icon name="lock" />
            <div>Break-glass access can only be opened by an account with the <strong>Break-glass</strong> role, signed in with a passkey within the last five minutes, from a registered device. Your account does not have that role.</div>
          </div>
        </div>
        <form v-else class="card-body stack" @submit.prevent="open">
          <div class="callout is-warn">
            <Icon name="zap" />
            <div>Break-glass access bypasses the regular rules for the selected service. Mandatory denies still apply, and every such session is visible to operators and the auditor.</div>
          </div>
          <div class="form-grid">
            <label class="field">
              <span class="label">Service</span>
              <select v-if="services.data.value" v-model="form.service" class="select" required>
                <option value="" disabled>Select a service</option>
                <option v-for="s in services.data.value.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
              <input v-else v-model="form.service" class="input" required placeholder="e.g. admin-ssh" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Duration (minutes)</span>
              <input v-model.number="form.minutes" class="input" type="number" min="1" max="30" required />
            </label>
            <label class="field full">
              <span class="label">Reason</span>
              <textarea v-model="form.reason" class="textarea" rows="3" required :minlength="MIN_REASON" placeholder="What is happening and why regular access is not enough" />
              <span class="hint">At least {{ MIN_REASON }} characters. The reason is recorded with the session.</span>
            </label>
            <label class="field full">
              <span class="label">Incident <span class="optional">(optional)</span></span>
              <select v-if="incidents.data.value" v-model="form.incident" class="select">
                <option value="">No incident</option>
                <option v-for="i in openIncidents" :key="i.id" :value="i.id">{{ i.title }}</option>
              </select>
              <input v-else v-model="form.incident" class="input" placeholder="incident ID, e.g. inc-…" spellcheck="false" autocomplete="off" />
            </label>
          </div>
          <ErrorNote :error="opening.error.value" />
          <div class="row">
            <button type="submit" class="btn btn-danger" :disabled="!valid || opening.busy.value"><span v-if="opening.busy.value" class="spinner" /><Icon v-else name="zap" />Open break-glass access</button>
            <span class="muted small">The console sends a proof of your device key with the request.</span>
          </div>
        </form>
      </section>

      <section v-if="result" class="card">
        <header class="card-head">
          <h2>Break-glass access opened</h2>
          <StatusBadge tone="info">valid until <TimeText :at="result.expiresAt" mode="time" /></StatusBadge>
        </header>
        <div class="card-body">
          <dl class="kv">
            <dt>Service</dt>
            <dd>{{ result.session.service }}</dd>
            <dt>Session</dt>
            <dd class="mono">{{ result.session.id }}</dd>
            <dt>Permit audience</dt>
            <dd class="mono">{{ result.audience }}</dd>
            <dt>Relay</dt>
            <dd class="mono">{{ result.relays?.join(', ') || '—' }}</dd>
          </dl>
        </div>
        <div class="card-foot">The console does not show the connection permit: the STIT client on the registered device picks it up.</div>
      </section>
    </div>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Break-glass sessions</h2>
          <div class="sub">{{ isAdmin ? 'All break-glass sessions in this environment.' : 'Your break-glass sessions.' }}</div>
        </div>
      </header>
      <DataState :loading="sessions.loading.value" :error="sessions.error.value" :empty="emergency.length === 0" compact icon="zap" empty-title="No break-glass sessions" empty-text="Break-glass access has not been used." @retry="sessions.reload()">
        <ul class="emergency">
          <li v-for="s in emergency" :key="s.id">
            <div class="spread">
              <span><Who :subject="s.subject" /> <span class="muted">→</span> <strong>{{ s.service }}</strong></span>
              <StatusBadge :tone="sessionStateTone(s.state)">{{ sessionStateLabel(s.state) }}</StatusBadge>
            </div>
            <p class="reason">{{ (s.purpose ?? '').replace(/^break-glass:\s*/, '') }}</p>
            <div class="muted small"><TimeText :at="s.startedAt" mode="datetime" /> – <TimeText :at="s.expiresAt" mode="time" /></div>
          </li>
        </ul>
      </DataState>
    </section>
  </div>
</template>

<style scoped>
.emergency {
  display: flex;
  flex-direction: column;
}
.emergency li {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: var(--s3) var(--s5);
}
.emergency li + li {
  border-top: 1px solid var(--border);
}
.reason {
  font-size: var(--text-sm);
  color: var(--text-2);
}
</style>
