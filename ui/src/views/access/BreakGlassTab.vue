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
            <h2>Otvori hitni pristup</h2>
            <div class="sub">Najviše 30 minuta, jedan servis, uz razlog i nezavisan trag.</div>
          </div>
        </header>
        <div v-if="!canOpen" class="card-body">
          <div class="callout">
            <Icon name="lock" />
            <div>Hitni pristup otvara samo nalog sa ulogom <strong>Hitni pristup</strong>, prijavljen passkey-em u poslednjih pet minuta, sa registrovanog uređaja. Vaš nalog nema tu ulogu.</div>
          </div>
        </div>
        <form v-else class="card-body stack" @submit.prevent="open">
          <div class="callout is-warn">
            <Icon name="zap" />
            <div>Hitni pristup zaobilazi redovna pravila za izabrani servis. Obavezne zabrane i dalje važe, a svaka ovakva sesija je vidljiva operaterima i revizoru.</div>
          </div>
          <div class="form-grid">
            <label class="field">
              <span class="label">Servis</span>
              <select v-if="services.data.value" v-model="form.service" class="select" required>
                <option value="" disabled>Izaberite servis</option>
                <option v-for="s in services.data.value.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
              <input v-else v-model="form.service" class="input" required placeholder="npr. admin-ssh" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Trajanje (minuta)</span>
              <input v-model.number="form.minutes" class="input" type="number" min="1" max="30" required />
            </label>
            <label class="field full">
              <span class="label">Razlog</span>
              <textarea v-model="form.reason" class="textarea" rows="3" required :minlength="MIN_REASON" placeholder="Šta se dešava i zašto redovan pristup nije dovoljan" />
              <span class="hint">Najmanje {{ MIN_REASON }} znakova. Razlog se beleži uz sesiju.</span>
            </label>
            <label class="field full">
              <span class="label">Incident <span class="optional">(opciono)</span></span>
              <select v-if="incidents.data.value" v-model="form.incident" class="select">
                <option value="">Bez incidenta</option>
                <option v-for="i in openIncidents" :key="i.id" :value="i.id">{{ i.title }}</option>
              </select>
              <input v-else v-model="form.incident" class="input" placeholder="oznaka incidenta, npr. inc-…" spellcheck="false" autocomplete="off" />
            </label>
          </div>
          <ErrorNote :error="opening.error.value" />
          <div class="row">
            <button type="submit" class="btn btn-danger" :disabled="!valid || opening.busy.value"><span v-if="opening.busy.value" class="spinner" /><Icon v-else name="zap" />Otvori hitni pristup</button>
            <span class="muted small">Konzola uz zahtev šalje dokaz ključa vašeg uređaja.</span>
          </div>
        </form>
      </section>

      <section v-if="result" class="card">
        <header class="card-head">
          <h2>Hitni pristup je otvoren</h2>
          <StatusBadge tone="info">važi do <TimeText :at="result.expiresAt" mode="time" /></StatusBadge>
        </header>
        <div class="card-body">
          <dl class="kv">
            <dt>Servis</dt>
            <dd>{{ result.session.service }}</dd>
            <dt>Sesija</dt>
            <dd class="mono">{{ result.session.id }}</dd>
            <dt>Odredište dozvole</dt>
            <dd class="mono">{{ result.audience }}</dd>
            <dt>Relej</dt>
            <dd class="mono">{{ result.relays?.join(', ') || '—' }}</dd>
          </dl>
        </div>
        <div class="card-foot">Dozvolu za povezivanje konzola ne prikazuje: nju preuzima STIT klijent na registrovanom uređaju.</div>
      </section>
    </div>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Hitne sesije</h2>
          <div class="sub">{{ isAdmin ? 'Sve hitne sesije u okruženju.' : 'Vaše hitne sesije.' }}</div>
        </div>
      </header>
      <DataState :loading="sessions.loading.value" :error="sessions.error.value" :empty="emergency.length === 0" compact icon="zap" empty-title="Nema hitnih sesija" empty-text="Hitni pristup nije korišćen." @retry="sessions.reload()">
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
