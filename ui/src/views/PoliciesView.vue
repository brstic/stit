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
const limits = ref<{ kind: 'service' | 'operation'; name: string; only: string }[]>([])
const saving = useAction()
function startEdit() {
  draft.value = (management.data.value?.invariants ?? []).map((i) => ({ ...i }))
  limits.value = (management.data.value?.limits ?? []).map((l) => ({ kind: l.operation ? 'operation' : 'service', name: l.operation || l.service || '', only: (l.only ?? []).join(', ') }))
  saving.reset()
  editing.value = true
}
async function saveManagement() {
  const rows = draft.value.map((i) => ({ service: i.service.trim(), principal: i.principal.trim() })).filter((i) => i.service || i.principal)
  const caps = limits.value.filter((l) => l.name.trim()).map((l) => ({ [l.kind]: l.name.trim(), only: l.only.split(/[\s,]+/).filter(Boolean) }))
  const version = management.data.value?.version
  const r = await saving.run(() => api.saveManagement(rows, caps, version && version > 0 ? version : 'create'))
  if (r) {
    editing.value = false
    toast.ok('Management access saved')
    await management.reload()
  }
}
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Policies and releases</h1>
        <p class="lead">Every change is a revision: a service owner proposes it, a second person approves it, and an operator releases it gradually.</p>
      </div>
      <RouterLink v-if="canPropose" to="/policies/new" class="btn btn-primary"><Icon name="plus" />New revision</RouterLink>
      <span v-else class="muted small">New revisions are proposed by a service owner.</span>
    </header>

    <section class="card">
      <header class="card-head">
        <h2>Revisions</h2>
        <span v-if="rollout?.stable" class="sub">Active revision: #{{ rollout.stable.number }}<template v-if="rollout.candidate"> · rolling out #{{ rollout.candidate.number }}</template></span>
      </header>
      <DataState :loading="revisions.loading.value" :error="revisions.error.value" :empty="!revisions.data.value?.revisions.length" icon="doc" empty-title="No revisions yet" empty-text="The first revision is created in the onboarding wizard or by a service owner's proposal." @retry="revisions.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Revision</th>
                <th>Change summary</th>
                <th>Author</th>
                <th>Approvals</th>
                <th>State</th>
                <th>Proposed</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="r in revisions.data.value?.revisions" :key="r.number" class="is-clickable" @click="router.push(`/policies/${r.number}`)">
                <td>
                  <RouterLink :to="`/policies/${r.number}`" class="cell-main" @click.stop>#{{ r.number }}</RouterLink>
                  <div class="cell-sub"><HashText :value="r.hash" /></div>
                </td>
                <td class="summary">{{ r.summary || '—' }}</td>
                <td><Who :subject="r.author" /></td>
                <td>
                  <template v-if="r.approvals.length">
                    <div v-for="a in r.approvals" :key="a.approver + a.at"><Who :subject="a.approver" /></div>
                  </template>
                  <span v-else class="muted">Awaiting a second person</span>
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
            <h2>Releases</h2>
            <div class="sub">Gradual rollout of an approved revision to the instances.</div>
          </div>
        </header>
        <DataState :loading="releases.loading.value" :error="releases.error.value" :empty="!releases.data.value?.releases.length" icon="play" empty-title="No releases yet" empty-text="An operator starts a release from an approved revision." @retry="releases.reload()">
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Revision</th>
                  <th>State</th>
                  <th>Stage</th>
                  <th>Started by</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="r in releases.data.value?.releases" :key="r.id" class="is-clickable" @click="router.push(`/releases/${r.id}`)">
                  <td>
                    <RouterLink :to="`/releases/${r.id}`" class="cell-main" @click.stop>#{{ r.policy.number }}</RouterLink>
                    <div v-if="r.previous" class="cell-sub">after #{{ r.previous.number }}</div>
                    <div v-if="r.rollbackOf" class="cell-sub">rollback of the release of revision #{{ r.rollbackOf }}</div>
                  </td>
                  <td>
                    <StatusBadge :tone="releaseStateTone(r.state)" :icon="r.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(r.state) }}</StatusBadge>
                    <div v-if="r.reason" class="cell-sub">{{ haltReasonText(r.reason) }}</div>
                  </td>
                  <td class="nowrap">{{ r.state === 'completed' ? 'all stages' : `${r.stages[r.stage] ?? '—'}%` }} <span class="muted">({{ Math.min(r.stage + 1, r.stages.length) }}/{{ r.stages.length }})</span></td>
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
            <h2>Management access</h2>
            <div class="sub">Access that no release may remove, and rights that none may give.</div>
          </div>
          <button v-if="canManage && !editing && management.data.value" type="button" class="btn btn-sm" @click="startEdit">Edit</button>
        </header>
        <DataState :loading="management.loading.value" :error="management.error.value" compact @retry="management.reload()">
          <form v-if="editing" class="card-body stack" @submit.prevent="saveManagement">
            <div v-for="(row, i) in draft" :key="i" class="inv-row">
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Service</span>
                <input v-model="row.service" class="input input-sm" placeholder="admin-ssh" required spellcheck="false" />
              </label>
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Who must keep access</span>
                <input v-model="row.principal" class="input input-sm" placeholder="group:ops" required spellcheck="false" />
              </label>
              <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-label="`Remove entry ${i + 1}`" @click="draft.splice(i, 1)"><Icon name="x" /></button>
            </div>
            <div><button type="button" class="btn btn-ghost btn-sm" @click="draft.push({ service: '', principal: '' })"><Icon name="plus" />Add entry</button></div>
            <div v-for="(row, i) in limits" :key="`limit-${i}`" class="inv-row limit-row">
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Off limits</span>
                <select v-model="row.kind" class="input input-sm">
                  <option value="service">Service</option>
                  <option value="operation">Operation</option>
                </select>
              </label>
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Name</span>
                <input v-model="row.name" class="input input-sm" placeholder="orders-db" required spellcheck="false" />
              </label>
              <label class="field">
                <span class="label" :class="{ 'sr-only': i > 0 }">Except for</span>
                <input v-model="row.only" class="input input-sm" placeholder="group:dba, workload:orders-api" spellcheck="false" />
              </label>
              <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-label="`Remove limit ${i + 1}`" @click="limits.splice(i, 1)"><Icon name="x" /></button>
            </div>
            <div><button type="button" class="btn btn-ghost btn-sm" @click="limits.push({ kind: 'service', name: '', only: '' })"><Icon name="plus" />Add limit</button></div>
            <ErrorNote :error="saving.error.value" />
            <div class="row">
              <button type="submit" class="btn btn-primary btn-sm" :disabled="saving.busy.value"><span v-if="saving.busy.value" class="spinner" />Save</button>
              <button type="button" class="btn btn-sm" @click="editing = false">Cancel</button>
            </div>
          </form>
          <template v-else>
            <ul v-if="management.data.value?.invariants?.length" class="invariants">
              <li v-for="i in management.data.value.invariants" :key="i.service + i.principal">
                <Icon name="lock" />
                <span><code>{{ i.principal }}</code> keeps access to service <strong>{{ i.service }}</strong></span>
              </li>
            </ul>
            <div v-else class="state compact">
              <p>No access has been declared essential. A release that would lock you out will not be refused.</p>
            </div>
            <ul v-if="management.data.value?.limits?.length" class="invariants">
              <li v-for="(l, i) in management.data.value.limits" :key="i">
                <Icon name="lock" />
                <span>{{ l.operation ? 'Operation' : 'Service' }} <strong>{{ l.operation || l.service }}</strong> only for <code>{{ l.only?.join(', ') || 'nobody' }}</code></span>
              </li>
            </ul>
            <div class="card-foot">A release that would break any of these entries is refused before it reaches the instances. The list is changed by a security reviewer.</div>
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
.limit-row {
  grid-template-columns: 104px minmax(0, 1fr) minmax(0, 1.4fr) 30px;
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
