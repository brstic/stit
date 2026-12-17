<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import type { Invariant } from '@/api/types'
import { api, ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { haltReasonText, releaseStateLabel, releaseStateTone, revisionStateLabel, revisionStateTone } from '@/lib/labels'

const router = useRouter()
const revisions = useLoad(() => api.revisions(), { poll: 20_000 })
const releases = useLoad(() => api.releases(), { poll: 20_000 })
const management = useLoad(() => api.management())

const canPropose = session.hasRole(ROLE.owner)
const canManage = session.hasRole(ROLE.reviewer)
const rollout = computed(() => releases.data.value?.rollout)

// Editing the list of access that must survive every release.
const editing = ref(false)
const draft = ref<Invariant[]>([])
const saving = useAction()
function startEdit() {
  draft.value = (management.data.value?.invariants ?? []).map((i) => ({ ...i }))
  saving.reset()
  editing.value = true
}
async function saveManagement() {
  const rows = draft.value.map((i) => ({ service: i.service.trim(), principal: i.principal.trim() })).filter((i) => i.service || i.principal)
  const version = management.data.value?.version
  const r = await saving.run(() => api.saveManagement(rows, version && version > 0 ? version : 'create'))
  if (r) {
    editing.value = false
    toast.ok('Upravljački pristup je sačuvan')
    await management.reload()
  }
}
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Politike i objave</h1>
        <p class="lead">Svaka promena je revizija: predlaže je vlasnik servisa, odobrava druga osoba, a operater je objavljuje postepeno.</p>
      </div>
      <RouterLink v-if="canPropose" to="/politike/nova" class="btn btn-primary"><Icon name="plus" />Nova revizija</RouterLink>
      <span v-else class="muted small">Novu reviziju predlaže vlasnik servisa.</span>
    </header>

    <section class="card">
      <header class="card-head">
        <h2>Revizije</h2>
        <span v-if="rollout?.stable" class="sub">Aktivna je revizija #{{ rollout.stable.number }}<template v-if="rollout.candidate"> · u objavi #{{ rollout.candidate.number }}</template></span>
      </header>
      <DataState :loading="revisions.loading.value" :error="revisions.error.value" :empty="!revisions.data.value?.revisions.length" icon="doc" empty-title="Još nema revizija" empty-text="Prva revizija nastaje u čarobnjaku za uvođenje ili predlogom vlasnika servisa." @retry="revisions.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Revizija</th>
                <th>Sažetak promene</th>
                <th>Autor</th>
                <th>Odobrenja</th>
                <th>Stanje</th>
                <th>Predložena</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in revisions.data.value?.revisions" :key="r.number" class="is-clickable" @click="router.push(`/politike/${r.number}`)">
                <td>
                  <RouterLink :to="`/politike/${r.number}`" class="cell-main" @click.stop>#{{ r.number }}</RouterLink>
                  <div class="cell-sub"><HashText :value="r.hash" /></div>
                </td>
                <td class="summary">{{ r.summary || '—' }}</td>
                <td><Who :subject="r.author" /></td>
                <td>
                  <template v-if="r.approvals.length">
                    <div v-for="a in r.approvals" :key="a.approver + a.at"><Who :subject="a.approver" /></div>
                  </template>
                  <span v-else class="muted">Čeka drugu osobu</span>
                </td>
                <td><StatusBadge :tone="revisionStateTone(r.state)" :icon="r.state === 'active' ? 'check' : undefined">{{ revisionStateLabel(r.state) }}</StatusBadge></td>
                <td class="nowrap"><TimeText :at="r.createdAt" mode="datetime" /></td>
              </tr>
            </tbody>
          </table>
        </div>
      </DataState>
    </section>

    <div class="grid cols-main">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Objave</h2>
            <div class="sub">Postepeno uvođenje odobrene revizije na instance.</div>
          </div>
        </header>
        <DataState :loading="releases.loading.value" :error="releases.error.value" :empty="!releases.data.value?.releases.length" icon="play" empty-title="Još nema objava" empty-text="Objavu pokreće operater iz odobrene revizije." @retry="releases.reload()">
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Revizija</th>
                  <th>Stanje</th>
                  <th>Faza</th>
                  <th>Pokrenuo</th>
                  <th>Početak</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in releases.data.value?.releases" :key="r.id" class="is-clickable" @click="router.push(`/objave/${r.id}`)">
                  <td>
                    <RouterLink :to="`/objave/${r.id}`" class="cell-main" @click.stop>#{{ r.policy.number }}</RouterLink>
                    <div v-if="r.previous" class="cell-sub">posle #{{ r.previous.number }}</div>
                    <div v-if="r.rollbackOf" class="cell-sub">vraćanje objave revizije #{{ r.rollbackOf }}</div>
                  </td>
                  <td>
                    <StatusBadge :tone="releaseStateTone(r.state)" :icon="r.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(r.state) }}</StatusBadge>
                    <div v-if="r.reason" class="cell-sub">{{ haltReasonText(r.reason) }}</div>
                  </td>
                  <td class="nowrap">{{ r.state === 'completed' ? 'sve faze' : `${r.stages[r.stage] ?? '—'}%` }} <span class="muted">({{ Math.min(r.stage + 1, r.stages.length) }}/{{ r.stages.length }})</span></td>
                  <td><Who :subject="r.createdBy" /></td>
                  <td class="nowrap"><TimeText :at="r.createdAt" mode="datetime" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </DataState>
      </section>

      <section class="card">
        <header class="card-head">
          <div>
            <h2>Upravljački pristup</h2>
            <div class="sub">Pristup koji nijedna objava ne sme da ukine.</div>
          </div>
          <button v-if="canManage && !editing && management.data.value" type="button" class="btn btn-sm" @click="startEdit">Izmeni</button>
        </header>
        <DataState :loading="management.loading.value" :error="management.error.value" compact @retry="management.reload()">
          <form v-if="editing" class="card-body stack" @submit.prevent="saveManagement">
            <div v-for="(row, i) in draft" :key="i" class="inv-row">
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Servis</span>
                <input v-model="row.service" class="input input-sm" placeholder="admin-ssh" required spellcheck="false" />
              </label>
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Ko mora zadržati pristup</span>
                <input v-model="row.principal" class="input input-sm" placeholder="group:ops" required spellcheck="false" />
              </label>
              <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-label="`Ukloni stavku ${i + 1}`" @click="draft.splice(i, 1)"><Icon name="x" /></button>
            </div>
            <div><button type="button" class="btn btn-ghost btn-sm" @click="draft.push({ service: '', principal: '' })"><Icon name="plus" />Dodaj stavku</button></div>
            <ErrorNote :error="saving.error.value" />
            <div class="row">
              <button type="submit" class="btn btn-primary btn-sm" :disabled="saving.busy.value"><span v-if="saving.busy.value" class="spinner" />Sačuvaj</button>
              <button type="button" class="btn btn-sm" @click="editing = false">Odustani</button>
            </div>
          </form>
          <template v-else>
            <ul v-if="management.data.value?.invariants?.length" class="invariants">
              <li v-for="i in management.data.value.invariants" :key="i.service + i.principal">
                <Icon name="lock" />
                <span><code>{{ i.principal }}</code> zadržava pristup servisu <strong>{{ i.service }}</strong></span>
              </li>
            </ul>
            <div v-else class="state compact">
              <p>Nijedan pristup nije proglašen neophodnim. Objava koja bi vas zaključala neće biti odbijena.</p>
            </div>
            <div class="card-foot">Objava koja bi prekinula neku od ovih stavki odbija se pre nego što stigne do instanci. Listu menja bezbednosni pregled.</div>
          </template>
        </DataState>
      </section>
    </div>
  </div>
</template>

<style scoped>
.summary {
  max-width: 420px;
}
.inv-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) 30px;
  gap: var(--s2);
  align-items: end;
}
.invariants {
  display: flex;
  flex-direction: column;
}
.invariants li {
  display: flex;
  gap: var(--s3);
  align-items: center;
  padding: var(--s3) var(--s5);
  font-size: var(--text-sm);
}
.invariants li + li {
  border-top: 1px solid var(--border);
}
.invariants .icon {
  color: var(--text-3);
  flex: none;
}
.invariants code {
  font-family: var(--font-mono);
  font-size: 0.75rem;
}
</style>
