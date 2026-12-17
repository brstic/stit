<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '@/auth/session'
import CoverageChecks from '@/components/CoverageChecks.vue'
import DataState from '@/components/DataState.vue'
import ExposureGraph from '@/components/ExposureGraph.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import LevelBadge from '@/components/LevelBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { useLoad } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { accessLabel, resourceKindLabel, revisionStateLabel, scenarioLabel, scopeLabel, severityLabel, severityTone, viaLabel } from '@/lib/labels'

const route = useRoute()
const router = useRouter()

const services = useLoad(() => api.services())
const revisions = useLoad(() => api.revisions())

const service = computed(() => (typeof route.params.service === 'string' ? route.params.service : ''))
const scenario = computed(() => (route.query.scenario === 'stolen-account' ? 'stolen-account' : 'process-takeover'))
const principal = computed(() => (typeof route.query.principal === 'string' ? route.query.principal : ''))
const revision = computed(() => {
  const n = Number(route.query.revizija)
  return Number.isInteger(n) && n > 0 ? n : undefined
})

// Without a service in the address, start with the first one the API lists
// that has a described process behind it.
watch(
  () => [service.value, services.data.value] as const,
  ([current, list]) => {
    if (current || !list?.services.length) return
    const first = list.services.find((s) => s.workload) ?? list.services[0]!
    void router.replace({ path: `/kompromitacija/${encodeURIComponent(first.name)}`, query: route.query })
  },
  { immediate: true },
)

const report = useLoad(
  () => (service.value ? api.exposure(service.value, { scenario: scenario.value, principal: principal.value || undefined, revision: revision.value }) : Promise.resolve(undefined)),
  { watch: [service, scenario, principal, revision] },
)

const selected = ref<number | null>(null)
watch(() => report.data.value, () => (selected.value = null))

const paths = computed(() => report.data.value?.paths ?? [])
const unknown = computed(() => report.data.value?.unknown ?? [])
const unconfirmed = computed(() => paths.value.filter((p) => !p.confirmed).length)

function setQuery(patch: Record<string, string | undefined>) {
  const q: Record<string, string> = {}
  for (const [k, v] of Object.entries({ ...route.query, ...patch })) if (typeof v === 'string' && v) q[k] = v
  void router.replace({ path: route.path, query: q })
}
function setService(name: string) {
  void router.replace({ path: `/kompromitacija/${encodeURIComponent(name)}`, query: route.query })
}
const principalDraft = ref(principal.value)
watch(principal, (p) => (principalDraft.value = p))

const startLabel = computed(() => {
  const r = report.data.value
  if (!r) return ''
  if (r.scenario === 'stolen-account') return r.principal || 'nalog nije izabran'
  return r.workload || 'servis ne imenuje proces'
})
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Pregled kompromitacije</h1>
        <p class="lead">Šta napadač može da dosegne ako preuzme proces iza servisa ili ukrade nalog — prema politici i dokazima koje kontrolna ravan ima.</p>
      </div>
    </header>

    <section class="card controls">
      <label class="field">
        <span class="label">Servis</span>
        <select class="select" :value="service" :disabled="!services.data.value" @change="setService(($event.target as HTMLSelectElement).value)">
          <option v-if="!service" value="" disabled>Izaberite servis</option>
          <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}{{ s.workload ? ` — proces ${s.workload}` : '' }}</option>
        </select>
      </label>
      <div class="field">
        <span id="scenario-label" class="label">Pretpostavka</span>
        <div class="seg" role="group" aria-labelledby="scenario-label">
          <button type="button" :aria-pressed="scenario === 'process-takeover'" @click="setQuery({ scenario: undefined, principal: undefined })">{{ scenarioLabel('process-takeover') }}</button>
          <button type="button" :aria-pressed="scenario === 'stolen-account'" @click="setQuery({ scenario: 'stolen-account' })">{{ scenarioLabel('stolen-account') }}</button>
        </div>
      </div>
      <form v-if="scenario === 'stolen-account'" class="field principal" @submit.prevent="setQuery({ principal: principalDraft.trim() || undefined })">
        <label class="label" for="principal">Nalog ili grupa</label>
        <div class="row row-tight nowrap-row">
          <input id="principal" v-model="principalDraft" class="input" placeholder="npr. group:dba" autocomplete="off" spellcheck="false" />
          <button type="submit" class="btn">Prikaži</button>
        </div>
      </form>
      <label class="field">
        <span class="label">Politika</span>
        <select class="select" :value="revision ?? ''" @change="setQuery({ revizija: ($event.target as HTMLSelectElement).value || undefined })">
          <option value="">Aktivna revizija</option>
          <option v-for="r in revisions.data.value?.revisions" :key="r.number" :value="r.number">#{{ r.number }} — {{ revisionStateLabel(r.state).toLowerCase() }}</option>
        </select>
      </label>
    </section>

    <DataState :loading="report.loading.value || services.loading.value" :error="report.error.value ?? services.error.value" :empty="!report.data.value" :rows="6" icon="target" empty-title="Izaberite servis" empty-text="Pregled se računa za jedan servis." @retry="report.reload()">
      <template v-if="report.data.value">
        <section class="summary card">
          <div>
            <div class="eyebrow">Polazna tačka</div>
            <div class="sum-main">{{ startLabel }}</div>
            <div class="sum-sub">{{ scenarioLabel(report.data.value.scenario) }} · revizija #{{ report.data.value.revision }} <HashText :value="report.data.value.policyHash" :length="8" /></div>
          </div>
          <div>
            <div class="eyebrow">Nivo pokrivenosti</div>
            <div class="sum-main"><LevelBadge :level="report.data.value.coverage.level" :name="report.data.value.coverage.name" /></div>
            <div class="sum-sub">Preostaje: {{ report.data.value.coverage.residual }}</div>
          </div>
          <div>
            <div class="eyebrow">Najgori potvrđen ishod</div>
            <div class="sum-text">{{ report.data.value.worst }}</div>
          </div>
          <div>
            <div class="eyebrow">Prekid pristupa</div>
            <div class="sum-text">{{ report.data.value.cutOff }}</div>
          </div>
        </section>

        <section class="card">
          <header class="card-head">
            <div>
              <h2>Šta je dosegljivo</h2>
              <div class="sub">
                {{ count(paths.length, 'put', 'puta', 'puteva') }}<template v-if="unconfirmed"> · {{ unconfirmed }} bez važećeg dokaza</template>
                <template v-if="unknown.length"> · {{ count(unknown.length, 'nepoznata stavka', 'nepoznate stavke', 'nepoznatih stavki') }}</template>
              </div>
            </div>
          </header>
          <div v-if="paths.length" class="card-body">
            <ExposureGraph v-model:selected="selected" :paths="paths" />
          </div>
          <div v-else class="state compact">
            <span class="state-icon"><Icon name="target" /></span>
            <h3>Nijedan put nije opisan</h3>
            <p>{{ report.data.value.worst }}</p>
            <p v-if="unknown.length" class="state-meta">To nije potvrda da puta nema: pogledajte šta je ostalo nepoznato.</p>
          </div>
        </section>

        <div class="grid cols-main">
          <section class="card">
            <header class="card-head">
              <div>
                <h2>Putevi i granice</h2>
                <div class="sub">Koliko daleko svaki put ide i koje ga pravilo otvara.</div>
              </div>
            </header>
            <div v-if="!paths.length" class="state compact"><p>Nema puteva za prikaz.</p></div>
            <ul v-else class="paths">
              <li v-for="(p, i) in paths" :key="i" :class="{ 'is-selected': selected === i, 'is-unconfirmed': !p.confirmed }">
                <button type="button" class="path-head" :aria-expanded="selected === i" @click="selected = selected === i ? null : i">
                  <span class="grow">
                    <span class="path-target">{{ p.target }}</span>
                    <span class="path-sub">{{ resourceKindLabel(p.kind) }} · {{ p.access.map(accessLabel).join(' + ') }} · {{ scopeLabel(p.scope) }}</span>
                  </span>
                  <StatusBadge v-if="!p.confirmed" tone="unknown">Nepotvrđeno</StatusBadge>
                  <StatusBadge :tone="severityTone(p.severity)">{{ severityLabel(p.severity) }}</StatusBadge>
                  <Icon :name="selected === i ? 'chevron-down' : 'chevron-right'" />
                </button>
                <div class="path-bound">{{ p.bound.summary }}</div>
                <div v-if="selected === i" class="path-body">
                  <ol class="hops">
                    <li v-for="(h, hi) in p.hops" :key="hi">
                      <span class="hop-line"><code>{{ h.from }}</code> <span class="via">{{ viaLabel(h.via) }}</span> <code>{{ h.to }}</code></span>
                      <span v-if="h.detail" class="hop-detail">{{ h.detail }}</span>
                    </li>
                  </ol>
                  <dl class="kv">
                    <template v-if="p.condition">
                      <dt>Uslov</dt>
                      <dd>{{ p.condition }}</dd>
                    </template>
                    <dt>Otvara ga</dt>
                    <dd>
                      <span v-for="g in p.grantedBy" :key="g" class="tag grant">{{ g }}</span>
                    </dd>
                    <dt>Dokaz</dt>
                    <dd>{{ p.confirmed ? 'Put je potvrđen politikom i dokazima.' : 'Put zavisi od nečega za šta nema važećeg dokaza.' }}</dd>
                  </dl>
                </div>
              </li>
            </ul>
          </section>

          <div class="stack stack-lg">
            <section class="card">
              <header class="card-head">
                <div>
                  <h2>Nepoznato</h2>
                  <div class="sub">Ono što provera nije mogla da utvrdi.</div>
                </div>
                <StatusBadge v-if="unknown.length" tone="unknown">{{ unknown.length }}</StatusBadge>
              </header>
              <div v-if="unknown.length" class="card-body stack">
                <div v-for="(u, i) in unknown" :key="i" class="callout is-unknown">
                  <Icon name="help" />
                  <div class="stack stack-sm">
                    <strong>{{ u.what }}</strong>
                    <span>{{ u.why }}</span>
                    <span class="resolve"><span class="eyebrow">Kako se zatvara</span> {{ u.resolve }}</span>
                  </div>
                </div>
              </div>
              <div v-else class="state compact"><p>Za ovaj servis provera nije ostavila ništa nepoznato.</p></div>
            </section>

            <section class="card">
              <header class="card-head">
                <div>
                  <h2>Provere pokrivenosti</h2>
                  <div class="sub">Dokazi iza nivoa {{ report.data.value.coverage.level }}.</div>
                </div>
              </header>
              <CoverageChecks :coverage="report.data.value.coverage" />
            </section>
          </div>
        </div>
      </template>
    </DataState>
  </div>
</template>

<style scoped>
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: var(--s4) var(--s5);
  padding: var(--s4) var(--s5);
}
.controls .field {
  flex: 0 1 260px;
}
.controls .field:has(.seg) {
  flex: 0 0 auto;
}
.controls .principal {
  flex: 1 1 260px;
  max-width: 340px;
}
.summary {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
}
.summary > div {
  padding: var(--s4) var(--s5);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.summary > div + div {
  border-left: 1px solid var(--border);
}
.sum-main {
  font-size: var(--text-lg);
  font-weight: 650;
  letter-spacing: -0.01em;
  overflow-wrap: anywhere;
}
.sum-sub {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.sum-text {
  font-size: var(--text-sm);
  color: var(--text);
  text-wrap: pretty;
}
@media (max-width: 1180px) {
  .summary {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .summary > div:nth-child(3) {
    border-left: 0;
  }
  .summary > div:nth-child(n + 3) {
    border-top: 1px solid var(--border);
  }
}
@media (max-width: 640px) {
  .summary {
    grid-template-columns: minmax(0, 1fr);
  }
  .summary > div + div {
    border-left: 0;
    border-top: 1px solid var(--border);
  }
}

.paths > li + li {
  border-top: 1px solid var(--border);
}
.paths > li.is-selected {
  background: var(--surface-2);
}
.path-head {
  width: 100%;
  display: flex;
  align-items: center;
  gap: var(--s3);
  padding: var(--s3) var(--s5) 2px;
  border: 0;
  background: none;
  text-align: left;
}
.path-head > .icon {
  color: var(--text-3);
}
.path-target {
  display: block;
  font-weight: 600;
  font-size: var(--text-sm);
  overflow-wrap: anywhere;
}
.path-sub {
  display: block;
  font-size: var(--text-xs);
  color: var(--text-3);
}
.path-bound {
  padding: 2px var(--s5) var(--s3);
  font-size: var(--text-sm);
  color: var(--text-2);
}
.path-body {
  padding: 0 var(--s5) var(--s4);
  display: flex;
  flex-direction: column;
  gap: var(--s4);
}
.hops {
  display: flex;
  flex-direction: column;
  gap: var(--s2);
  padding: var(--s3) var(--s4);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  background: var(--surface);
  counter-reset: hop;
}
.hops li {
  display: flex;
  flex-direction: column;
  font-size: var(--text-sm);
}
.hop-line code {
  font-family: var(--font-mono);
  font-size: 0.75rem;
}
.via {
  color: var(--brand-text);
  font-weight: 600;
  font-size: var(--text-xs);
  margin: 0 4px;
}
.via::before {
  content: '— ';
}
.via::after {
  content: ' →';
}
.hop-detail {
  color: var(--text-3);
  font-size: var(--text-xs);
  overflow-wrap: anywhere;
}
.grant {
  font-family: var(--font-mono);
  font-weight: 500;
  margin-right: 6px;
}
.resolve {
  color: var(--text-2);
}
.resolve .eyebrow {
  display: block;
}
</style>
