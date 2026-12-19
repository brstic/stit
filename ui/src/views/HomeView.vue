<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { api, AUDIT_ROLES, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import LevelBadge from '@/components/LevelBadge.vue'
import RolloutStages from '@/components/RolloutStages.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { useLoad } from '@/composables/useLoad'
import { count, plural } from '@/lib/format'
import { actionLabel, exposureLabel, healthLabel, healthTone, instanceStatusLabel, reasonLabel, releaseStateLabel, releaseStateTone, severityLabel, severityTone } from '@/lib/labels'

const router = useRouter()
const canAudit = session.hasRole(...AUDIT_ROLES)

const overview = useLoad(() => api.overview(), { poll: 15_000 })
const services = useLoad(() => api.services(), { poll: 30_000 })
const instances = useLoad(() => api.instances(), { poll: 15_000 })
const releaseId = computed(() => overview.data.value?.rollout.releaseId)
const release = useLoad(() => (releaseId.value ? api.release(releaseId.value) : Promise.resolve(null)), { watch: releaseId, poll: 10_000 })
const denials = useLoad(() => api.audit({ outcome: 'deny', limit: 8 }), { immediate: canAudit, poll: canAudit ? 20_000 : 0 })

function refresh() {
  void overview.reload()
  void services.reload()
  void instances.reload()
  void release.reload()
  if (canAudit) void denials.reload()
}

const ov = computed(() => overview.data.value)
const list = computed(() => services.data.value?.services ?? [])

// Names of the levels as the API gives them with each service.
const levelNames = computed(() => {
  const names = new Map<number, string>()
  for (const s of list.value) names.set(s.coverage.level, s.coverage.name)
  return names
})
const levels = computed(() => (ov.value?.levels ?? []).map((n, level) => ({ level, n, name: levelNames.value.get(level) })))
const maxLevelCount = computed(() => Math.max(1, ...levels.value.map((l) => l.n)))

const health = computed(() => {
  const by = new Map<string, number>()
  for (const i of instances.data.value?.instances ?? []) by.set(i.health, (by.get(i.health) ?? 0) + 1)
  return [...by.entries()].sort((a, b) => (a[0] === 'healthy' ? -1 : b[0] === 'healthy' ? 1 : a[0].localeCompare(b[0])))
})
const unhealthy = computed(() => (instances.data.value?.instances ?? []).filter((i) => i.health !== 'healthy'))
const releaseCounts = computed(() => Object.entries(release.data.value?.counts ?? {}).sort((a, b) => b[1] - a[1]))

function resourceOf(r: string | undefined) {
  if (!r) return '—'
  const i = r.indexOf('/')
  return i > 0 ? r.slice(i + 1) : r
}
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <div class="eyebrow">{{ session.state.me?.tenant }} · {{ session.state.environment }}</div>
        <h1>Protection status</h1>
        <p class="lead">What is confirmed, what is exposed and what is not yet known — per resource, with no aggregate score.</p>
      </div>
      <div class="row row-tight">
        <span v-if="overview.loadedAt.value" class="muted small">Refreshed <TimeText :at="overview.loadedAt.value" /></span>
        <button type="button" class="btn btn-sm" :disabled="overview.refreshing.value" @click="refresh">
          <span v-if="overview.refreshing.value" class="spinner" /><Icon v-else name="refresh" />Refresh
        </button>
      </div>
    </header>

    <DataState :loading="overview.loading.value" :error="overview.error.value" :rows="4" @retry="refresh">
      <template v-if="ov">
        <div v-if="ov.nextStep" class="callout is-info next">
          <Icon name="arrow-right" />
          <div class="grow">
            <div class="eyebrow">Next step</div>
            <div class="next-text">{{ ov.nextStep }}</div>
          </div>
          <RouterLink v-if="ov.findings > 0" to="/instances" class="btn btn-sm">Open findings</RouterLink>
        </div>

        <div class="stats">
          <RouterLink to="/services" class="stat">
            <span class="stat-label"><Icon name="layers" />Services</span>
            <span class="stat-value">{{ ov.services }}</span>
            <span class="stat-note">{{ ov.revision ? `in active revision #${ov.revision}` : 'in the active policy' }}</span>
          </RouterLink>
          <RouterLink to="/services" class="stat is-unknown">
            <span class="stat-label"><Icon name="help" />Unknown</span>
            <span class="stat-value">{{ ov.unknown }}</span>
            <span class="stat-note">{{ plural(ov.unknown, 'item', 'items') }} without evidence</span>
          </RouterLink>
          <RouterLink to="/instances" class="stat" :class="{ 'is-danger': ov.findings > 0 }">
            <span class="stat-label"><Icon name="alert" />Findings</span>
            <span class="stat-value">{{ ov.findings }}</span>
            <span class="stat-note">{{ ov.findings ? 'paths that bypass protection' : 'no open findings' }}</span>
          </RouterLink>
          <RouterLink to="/access/sessions" class="stat">
            <span class="stat-label"><Icon name="key" />Active sessions</span>
            <span class="stat-value">{{ ov.activeSessions }}</span>
            <span class="stat-note">revocation epoch {{ ov.revocationEpoch }}</span>
          </RouterLink>
          <RouterLink to="/incidents" class="stat" :class="{ 'is-danger': ov.openIncidents > 0 }">
            <span class="stat-label"><Icon name="incident" />Open incidents</span>
            <span class="stat-value">{{ ov.openIncidents }}</span>
            <span class="stat-note">{{ ov.openIncidents ? 'awaiting closure' : 'none open' }}</span>
          </RouterLink>
          <RouterLink to="/instances" class="stat" :class="{ 'is-warn': ov.instances.silent + ov.instances.revocationsBehind > 0 }">
            <span class="stat-label"><Icon name="server" />Instances</span>
            <span class="stat-value">{{ ov.instances.total - ov.instances.silent }}<small> / {{ ov.instances.total }}</small></span>
            <span class="stat-note">
              <template v-if="ov.instances.silent">{{ count(ov.instances.silent, 'not responding', 'not responding') }}</template>
              <template v-else>all reporting</template>
              <template v-if="ov.instances.revocationsBehind"> · {{ ov.instances.revocationsBehind }} behind on revocations</template>
            </span>
          </RouterLink>
        </div>

        <div class="grid cols-main">
          <div class="stack stack-lg">
            <section class="card">
              <header class="card-head">
                <div>
                  <h2>Protection by resource</h2>
                  <div class="sub">The level the evidence supports and the worst confirmed outcome of a compromised workload.</div>
                </div>
                <RouterLink to="/services" class="btn btn-ghost btn-sm">All services<Icon name="chevron-right" /></RouterLink>
              </header>
              <DataState :loading="services.loading.value" :error="services.error.value" :empty="list.length === 0" icon="layers" empty-title="No services described" empty-text="The active policy contains no services." @retry="services.reload()">
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Resource</th>
                        <th>Coverage level</th>
                        <th>What is exposed</th>
                        <th class="right" title="Items without evidence and paths that bypass protection">Open</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="s in list" :key="s.name" class="is-clickable" @click="router.push(`/exposure/${encodeURIComponent(s.name)}`)">
                        <td class="res">
                          <div class="row row-tight">
                            <RouterLink :to="`/exposure/${encodeURIComponent(s.name)}`" class="cell-main svc-link" @click.stop>{{ s.name }}</RouterLink>
                            <span v-if="s.exposure === 'public'" class="tag is-info">{{ exposureLabel(s.exposure) }}</span>
                            <span v-if="s.critical" class="tag">Critical</span>
                            <span v-if="s.frozen" class="tag is-danger">Frozen</span>
                          </div>
                          <div class="cell-sub">{{ s.owner }} · {{ s.site }}</div>
                        </td>
                        <td>
                          <LevelBadge :level="s.coverage.level" :name="s.coverage.name" />
                          <div class="cell-sub">Residual: {{ s.coverage.residual }}</div>
                        </td>
                        <td class="worst">
                          <StatusBadge v-if="s.worstSeverity" :tone="severityTone(s.worstSeverity)">{{ severityLabel(s.worstSeverity) }}</StatusBadge>
                          <div :class="{ muted: !s.worstSeverity }">{{ s.worst }}</div>
                        </td>
                        <td class="right open">
                          <StatusBadge v-if="s.unknown" tone="unknown" :title="`Unknown: ${s.unknown}`"><span class="sr-only">Unknown: </span>{{ s.unknown }}</StatusBadge>
                          <StatusBadge v-if="s.findings" tone="danger" icon="alert" :title="`Findings: ${s.findings}`"><span class="sr-only">Findings: </span>{{ s.findings }}</StatusBadge>
                          <span v-if="!s.unknown && !s.findings" class="muted">—</span>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </DataState>
            </section>

            <section class="card">
              <header class="card-head">
                <div>
                  <h2>Recent denials</h2>
                  <div class="sub">The latest requests the policy denied, from the audit trail.</div>
                </div>
                <RouterLink v-if="canAudit" :to="{ path: '/audit', query: { outcome: 'deny' } }" class="btn btn-ghost btn-sm">Full trail<Icon name="chevron-right" /></RouterLink>
              </header>
              <div v-if="!canAudit" class="state compact">
                <span class="state-icon"><Icon name="lock" /></span>
                <p>The audit trail is read by the auditor, security reviewer and operator roles.</p>
              </div>
              <DataState v-else :loading="denials.loading.value" :error="denials.error.value" :empty="!denials.data.value?.events.length" compact empty-title="No denied requests" empty-text="The trail contains no denials." @retry="denials.reload()">
                <div class="table-wrap">
                  <table class="table">
                    <thead>
                      <tr>
                        <th>Time</th>
                        <th>Who</th>
                        <th>What</th>
                        <th>Denial reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="e in denials.data.value?.events" :key="e.seq">
                        <td class="nowrap"><TimeText :at="e.time" /></td>
                        <td class="actor"><Who :subject="e.actor" /></td>
                        <td>
                          <div class="cell-main">{{ resourceOf(e.resource) }}</div>
                          <div class="cell-sub">{{ actionLabel(e.action) }}</div>
                        </td>
                        <td>{{ reasonLabel(e.reason) }}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </DataState>
            </section>
          </div>

          <div class="stack stack-lg">
            <section class="card">
              <header class="card-head">
                <h2>Policy and release</h2>
                <RouterLink to="/policies" class="btn btn-ghost btn-sm">Policies<Icon name="chevron-right" /></RouterLink>
              </header>
              <div class="card-body stack">
                <dl class="kv">
                  <dt>Active revision</dt>
                  <dd v-if="ov.rollout.stable">
                    <RouterLink :to="`/policies/${ov.rollout.stable.number}`"><strong>#{{ ov.rollout.stable.number }}</strong></RouterLink>
                    <HashText :value="ov.rollout.stable.hash" class="hash-gap" />
                  </dd>
                  <dd v-else class="muted">No policy has been published</dd>
                  <template v-if="ov.rollout.candidate">
                    <dt>Candidate</dt>
                    <dd>
                      <RouterLink :to="`/policies/${ov.rollout.candidate.number}`"><strong>#{{ ov.rollout.candidate.number }}</strong></RouterLink>
                      <HashText :value="ov.rollout.candidate.hash" class="hash-gap" />
                    </dd>
                  </template>
                </dl>
                <template v-if="releaseId">
                  <hr class="divider" />
                  <DataState :loading="release.loading.value" :error="release.error.value" compact :rows="2" @retry="release.reload()">
                    <div v-if="release.data.value" class="stack">
                      <div class="spread">
                        <span class="label">Staged release</span>
                        <StatusBadge :tone="releaseStateTone(release.data.value.release.state)">{{ releaseStateLabel(release.data.value.release.state) }}</StatusBadge>
                      </div>
                      <RolloutStages :release="release.data.value.release" />
                      <div class="row row-tight">
                        <span v-for="[status, n] in releaseCounts" :key="status" class="chip count-chip">{{ n }} · {{ instanceStatusLabel(status).toLowerCase() }}</span>
                      </div>
                      <RouterLink :to="`/releases/${releaseId}`" class="btn btn-sm">Open release</RouterLink>
                    </div>
                  </DataState>
                </template>
                <p v-else class="muted small">No release in progress.</p>
              </div>
            </section>

            <section class="card">
              <header class="card-head">
                <h2>Instances and health</h2>
                <RouterLink to="/instances" class="btn btn-ghost btn-sm">All instances<Icon name="chevron-right" /></RouterLink>
              </header>
              <DataState :loading="instances.loading.value" :error="instances.error.value" :empty="!instances.data.value?.instances.length" compact icon="server" empty-title="No instance has reported" @retry="instances.reload()">
                <div class="card-body stack">
                  <div class="row row-tight">
                    <StatusBadge v-for="[h, n] in health" :key="h" :tone="healthTone(h)" :icon="h === 'healthy' ? 'check' : undefined">{{ n }} · {{ healthLabel(h).toLowerCase() }}</StatusBadge>
                  </div>
                  <ul v-if="unhealthy.length" class="list-plain unhealthy">
                    <li v-for="i in unhealthy" :key="i.name">
                      <div class="spread">
                        <span class="cell-main">{{ i.name }}</span>
                        <span class="muted small">last seen <TimeText :at="i.lastSeen" /></span>
                      </div>
                      <div class="muted small">{{ healthLabel(i.health) }}<template v-if="i.active"> · running revision #{{ i.active.number }}</template></div>
                    </li>
                  </ul>
                  <p v-else class="muted small">All instances have confirmed the latest bundle and the latest revocation epoch.</p>
                </div>
              </DataState>
            </section>

            <section class="card">
              <header class="card-head"><h2>Level distribution</h2></header>
              <div class="card-body">
                <ul class="levels">
                  <li v-for="l in levels" :key="l.level">
                    <LevelBadge :level="l.level" compact />
                    <span class="level-label" :class="{ muted: !l.n }">{{ l.name ?? '—' }}</span>
                    <span class="meter" aria-hidden="true"><i :style="{ width: `${(l.n / maxLevelCount) * 100}%` }" /></span>
                    <span class="level-count">{{ l.n }}</span>
                  </li>
                </ul>
              </div>
            </section>
          </div>
        </div>
      </template>
    </DataState>
  </div>
</template>

<style scoped>
.next {
  align-items: center;
  background: var(--surface);
  box-shadow: var(--shadow-sm);
}
.next-text {
  color: var(--text);
  font-weight: 550;
  font-size: var(--text-md);
}
.stat.is-unknown {
  border-style: dashed;
  border-color: var(--border-strong);
  background-image: repeating-linear-gradient(135deg, var(--unknown-hatch) 0 2px, transparent 2px 9px);
}
.svc-link {
  color: var(--text);
}
.res .cell-main,
.res .cell-sub {
  white-space: nowrap;
}
.res .row {
  flex-wrap: wrap;
}
.worst {
  min-width: 170px;
}
.open {
  white-space: nowrap;
}
.open .badge + .badge {
  margin-left: 4px;
}
.worst .badge {
  margin-bottom: 4px;
}
.actor {
  max-width: 160px;
}
.hash-gap {
  margin-left: 8px;
}
.count-chip {
  height: 24px;
  font-size: var(--text-xs);
}
.unhealthy li {
  padding: var(--s2) 0;
}
.unhealthy li:first-child {
  padding-top: 0;
}
.levels {
  display: flex;
  flex-direction: column;
  gap: var(--s3);
}
.levels li {
  display: grid;
  grid-template-columns: 58px minmax(0, 1fr) 64px 18px;
  align-items: center;
  gap: var(--s3);
  font-size: var(--text-sm);
}
.level-label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.level-count {
  text-align: right;
  font-weight: 650;
  font-variant-numeric: tabular-nums;
}
</style>
