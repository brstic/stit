<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Delegation } from '@/api/types'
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
import { count, toDate } from '@/lib/format'
import type { Tone } from '@/lib/labels'

const delegations = useLoad(() => api.delegations(), { poll: 10_000 })
const isAdmin = session.hasRole(...ADMIN_ROLES)
const incidents = useLoad(() => api.incidents(), { immediate: isAdmin })
const openIncidents = computed(() => (incidents.data.value?.incidents ?? []).filter((i) => !i.closedAt))
const seesAll = session.hasRole(ROLE.operator, ROLE.auditor, ROLE.reviewer)
const me = session.state.me?.subject

interface Row {
  d: Delegation
  /** Tree guides: for each ancestor level, whether a line continues below. */
  guides: boolean[]
  last: boolean
}
interface Tree {
  root: Delegation
  rows: Row[]
  active: number
}

type State = 'active' | 'expired' | 'revoked'
function stateOf(d: Delegation): State {
  if (toDate(d.revokedAt)) return 'revoked'
  const end = toDate(d.expiresAt)
  return end && end.getTime() <= now.value ? 'expired' : 'active'
}
const stateLabel: Record<State, string> = { active: 'Aktivan', expired: 'Istekao', revoked: 'Opozvan' }
const stateTone: Record<State, Tone> = { active: 'info', expired: 'neutral', revoked: 'danger' }

// A task and the tasks its agent handed on, as the tree the API describes
// with `root` and `parent`.
const trees = computed<Tree[]>(() => {
  const all = delegations.data.value?.delegations ?? []
  const children = new Map<string, Delegation[]>()
  for (const d of all) {
    if (!d.parent) continue
    const list = children.get(d.parent) ?? []
    list.push(d)
    children.set(d.parent, list)
  }
  const ids = new Set(all.map((d) => d.id))
  const roots = all.filter((d) => !d.parent || !ids.has(d.parent))
  const byTime = (a: Delegation, b: Delegation) => a.createdAt.localeCompare(b.createdAt)
  const build = (root: Delegation): Tree => {
    const rows: Row[] = []
    const walk = (d: Delegation, guides: boolean[], last: boolean) => {
      rows.push({ d, guides, last })
      const kids = (children.get(d.id) ?? []).sort(byTime)
      kids.forEach((k, i) => walk(k, d === root ? [] : [...guides, !last], i === kids.length - 1))
    }
    walk(root, [], true)
    return { root, rows, active: rows.filter((r) => stateOf(r.d) === 'active').length }
  }
  return roots.sort((a, b) => b.createdAt.localeCompare(a.createdAt)).map(build)
})

const canRevoke = (d: Delegation) => stateOf(d) === 'active' && (d.owner === me || session.hasRole(ROLE.operator))
const target = ref<Delegation | null>(null)
const revoking = useAction()
const lastEpoch = ref<{ epoch: number; subject: string } | null>(null)
async function revoke(payload: { reason: string; incident: string }) {
  const d = target.value
  if (!d) return
  const r = await revoking.run(() => api.revokeDelegation(d.id, payload.reason, payload.incident))
  if (r) {
    target.value = null
    lastEpoch.value = { epoch: r.epoch, subject: d.agent }
    toast.ok('Zadatak je opozvan', `Prekinuto: ${count(r.ended.length, 'zadatak', 'zadatka', 'zadataka')} u ovom stablu.`)
    await delegations.reload()
  }
}
const budgetShare = (d: Delegation) => (d.budget > 0 ? Math.min(100, (d.spent / d.budget) * 100) : 0)
</script>

<template>
  <div class="stack stack-lg">
    <RevocationProgress v-if="lastEpoch" :epoch="lastEpoch.epoch" :subject="lastEpoch.subject" />

    <div class="callout">
      <Icon name="bot" />
      <div>
        AI agent radi u ime osobe, sa alatima i budžetom koji mu je ta osoba dala. Podzadatak nikad nema više od roditelja, a opoziv zadatka prekida i sve ispod njega.
        <template v-if="!seesAll"> Prikazani su samo zadaci koje ste vi pokrenuli.</template>
      </div>
    </div>

    <DataState :loading="delegations.loading.value" :error="delegations.error.value" :empty="trees.length === 0" :rows="5" icon="bot" empty-title="Nema delegiranih zadataka" empty-text="Kada neko poveri zadatak AI agentu, stablo zadatka se pojavljuje ovde." @retry="delegations.reload()">
      <section v-for="t in trees" :key="t.root.id" class="card">
        <header class="card-head">
          <div class="grow">
            <h2>{{ t.root.task }}</h2>
            <div class="sub">u ime <Who :subject="t.root.owner" plain /> · pokrenut <TimeText :at="t.root.createdAt" mode="datetime" /> · {{ count(t.rows.length, 'zadatak', 'zadatka', 'zadataka') }} u stablu, aktivnih {{ t.active }}</div>
          </div>
          <button v-if="canRevoke(t.root)" type="button" class="btn btn-danger-quiet btn-sm" @click="target = t.root"><Icon name="ban" />Opozovi celo stablo</button>
        </header>
        <ul class="tree">
          <li v-for="r in t.rows" :key="r.d.id" class="node" :class="`is-${stateOf(r.d)}`">
            <span class="guides" aria-hidden="true">
              <i v-for="(g, i) in r.guides" :key="i" class="guide" :class="{ on: g }" />
              <i v-if="r.d.id !== t.root.id" class="elbow" :class="{ last: r.last }" />
            </span>
            <span class="node-icon"><Icon name="bot" /></span>
            <div class="grow node-main">
              <div class="row row-tight">
                <span class="agent">{{ r.d.agent }}</span>
                <span class="muted small">dubina {{ r.d.depth }}</span>
                <StatusBadge :tone="stateTone[stateOf(r.d)]">{{ stateLabel[stateOf(r.d)] }}</StatusBadge>
              </div>
              <div v-if="r.d.id !== t.root.id" class="task">{{ r.d.task }}</div>
              <div class="row row-tight tools">
                <span v-for="tool in r.d.tools" :key="tool" class="tag mono">{{ tool }}</span>
              </div>
            </div>
            <div class="budget">
              <div class="budget-text">{{ r.d.spent }} / {{ r.d.budget }} <span class="muted">poziva</span></div>
              <span class="meter" :class="{ 'is-warn': budgetShare(r.d) >= 80 && budgetShare(r.d) < 100, 'is-danger': budgetShare(r.d) >= 100 }" role="img" :aria-label="`Potrošeno ${r.d.spent} od ${r.d.budget}`"><i :style="{ width: `${budgetShare(r.d)}%` }" /></span>
            </div>
            <div class="when">
              <template v-if="stateOf(r.d) === 'revoked'">opozvan <TimeText :at="r.d.revokedAt" /></template>
              <template v-else-if="stateOf(r.d) === 'expired'">istekao <TimeText :at="r.d.expiresAt" /></template>
              <template v-else>ističe <TimeText :at="r.d.expiresAt" /></template>
            </div>
            <div class="act">
              <button v-if="r.d.id !== t.root.id && canRevoke(r.d)" type="button" class="btn btn-ghost btn-sm" @click="target = r.d">Opozovi</button>
            </div>
          </li>
        </ul>
      </section>
    </DataState>

    <ReasonDialog
      :open="!!target"
      title="Opozovi zadatak"
      confirm-label="Opozovi zadatak"
      danger
      :busy="revoking.busy.value"
      :error="revoking.error.value"
      :incidents="isAdmin ? openIncidents : undefined"
      placeholder="Zašto se zadatak prekida"
      @close="target = null"
      @submit="revoke"
    >
      <dl v-if="target" class="kv">
        <dt>Agent</dt>
        <dd>{{ target.agent }}</dd>
        <dt>Zadatak</dt>
        <dd>{{ target.task }}</dd>
        <dt>U ime</dt>
        <dd>{{ target.owner }}</dd>
      </dl>
      <p class="small">Opoziv prekida ovaj zadatak i sve podzadatke ispod njega. Agent više ne može da koristi ključ zadatka.</p>
    </ReasonDialog>
  </div>
</template>

<style scoped>
.card + .card {
  margin-top: var(--s5);
}
.tree {
  display: flex;
  flex-direction: column;
}
.node {
  display: grid;
  grid-template-columns: auto 28px minmax(0, 1fr) 150px 150px 84px;
  align-items: center;
  gap: var(--s3);
  padding: 0 var(--s5);
  min-height: 64px;
}
.node + .node {
  border-top: 1px solid var(--border);
}
.node.is-expired .agent,
.node.is-revoked .agent {
  color: var(--text-2);
}
.guides {
  display: flex;
  align-self: stretch;
}
.guide,
.elbow {
  position: relative;
  width: 24px;
  display: block;
}
.guide.on::before,
.elbow::before {
  content: '';
  position: absolute;
  left: 11px;
  top: 0;
  bottom: 0;
  border-left: 1.5px solid var(--border-strong);
}
.elbow.last::before {
  bottom: 50%;
}
.elbow::after {
  content: '';
  position: absolute;
  left: 11px;
  top: 50%;
  width: 12px;
  border-top: 1.5px solid var(--border-strong);
}
.node-icon {
  width: 28px;
  height: 28px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  background: var(--surface-3);
  color: var(--text-2);
}
.node.is-active .node-icon {
  background: var(--brand-weak);
  color: var(--brand);
}
.node-main {
  padding: var(--s3) 0;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.agent {
  font-weight: 600;
  font-size: var(--text-sm);
}
.task {
  font-size: var(--text-sm);
  color: var(--text-2);
}
.tools .tag {
  font-weight: 500;
}
.budget-text {
  font-size: var(--text-sm);
  font-variant-numeric: tabular-nums;
  margin-bottom: 5px;
}
.when {
  font-size: var(--text-sm);
  color: var(--text-2);
}
.act {
  text-align: right;
}
@media (max-width: 1100px) {
  .node {
    grid-template-columns: auto 28px minmax(0, 1fr) 110px;
  }
  .when,
  .act {
    grid-column: 3 / -1;
    padding-bottom: var(--s3);
    text-align: left;
  }
  .when {
    padding-bottom: 0;
  }
  .act:empty {
    display: none;
  }
}
</style>
