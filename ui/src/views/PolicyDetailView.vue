<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import type { Simulation } from '@/api/types'
import { api, ROLE, session } from '@/auth/session'
import AppDialog from '@/components/AppDialog.vue'
import DataState from '@/components/DataState.vue'
import DiffView from '@/components/DiffView.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import IssueList from '@/components/IssueList.vue'
import SimulationReport from '@/components/SimulationReport.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { releaseStateLabel, releaseStateTone, revisionStateLabel, revisionStateTone, roleLabel } from '@/lib/labels'

const route = useRoute()
const router = useRouter()
const number = computed(() => Number(route.params.number))

const revision = useLoad(() => api.revision(number.value), { watch: number, poll: 15_000 })
const revisions = useLoad(() => api.revisions())
const releases = useLoad(() => api.releases(), { poll: 15_000 })

const rev = computed(() => revision.data.value)
const stable = computed(() => releases.data.value?.rollout.stable)
const myReleases = computed(() => (releases.data.value?.releases ?? []).filter((r) => r.policy.number === number.value))
const inProgress = computed(() => (releases.data.value?.releases ?? []).find((r) => r.state === 'rolling'))

// What the revision is compared with: the active one, or the one before it.
const baseChoice = ref<number | null>(null)
const baseNumber = computed(() => {
  if (baseChoice.value !== null) return baseChoice.value
  const others = (revisions.data.value?.revisions ?? []).map((r) => r.number).filter((n) => n !== number.value)
  if (stable.value && stable.value.number !== number.value) return stable.value.number
  const earlier = others.filter((n) => n < number.value)
  return earlier.length ? Math.max(...earlier) : null
})
watch(number, () => {
  baseChoice.value = null
  simulation.value = null
})
const base = useLoad(() => (baseNumber.value ? api.revision(baseNumber.value) : Promise.resolve(null)), { watch: baseNumber })

type Tab = 'diff' | 'simulation' | 'source' | 'issues'
const tab = ref<Tab>('diff')

const simulation = ref<Simulation | null>(null)
const simulating = useAction()
async function simulate() {
  const r = await simulating.run(() => api.simulate({ revision: number.value }))
  if (r) simulation.value = r
}

// ---- approval ---------------------------------------------------------------
const me = computed(() => session.state.me?.subject ?? '')
const isAuthor = computed(() => rev.value?.author === me.value)
const alreadyApproved = computed(() => !!rev.value?.approvals.some((a) => a.approver === me.value))
const canApprove = computed(() => session.hasRole(ROLE.reviewer) && !!rev.value && !isAuthor.value && !alreadyApproved.value && rev.value.state !== 'active')
const approveOpen = ref(false)
const comment = ref('')
const approving = useAction()
async function approve() {
  const r = rev.value
  if (!r) return
  const done = await approving.run(async () => {
    // The approval is bound to the content: the reviewer's key signs the hash.
    const signature = await session.approvalSignature(r.hash)
    return api.approve(r.number, { hash: r.hash, comment: comment.value.trim(), signature })
  })
  if (done) {
    approveOpen.value = false
    comment.value = ''
    toast.ok(`Revizija #${r.number} je odobrena`, 'Operater sada može da pokrene objavu.')
    await Promise.all([revision.reload(), revisions.reload()])
  }
}

// ---- release ----------------------------------------------------------------
const canRelease = computed(() => session.hasRole(ROLE.operator) && rev.value?.state === 'approved')
const releaseOpen = ref(false)
const stagesText = ref('5, 25, 100')
const note = ref('')
const releasing = useAction()
const stages = computed(() =>
  stagesText.value
    .split(/[\s,;]+/)
    .filter(Boolean)
    .map(Number),
)
const stagesValid = computed(() => {
  const s = stages.value
  return s.length > 0 && s.every((n, i) => Number.isInteger(n) && n > 0 && n <= 100 && (i === 0 || n > s[i - 1]!)) && s[s.length - 1] === 100
})
const breaks = computed(() => {
  const b = releasing.error.value?.extra.breaks ?? releasing.error.value?.extra.breaksManagement
  return Array.isArray(b) ? (b as string[]) : []
})
async function release() {
  const r = rev.value
  if (!r || !stagesValid.value) return
  const started = await releasing.run(() => api.startRelease({ revision: r.number, hash: r.hash, expectedStable: stable.value?.number, stages: stages.value, note: note.value.trim() || undefined }))
  if (started) {
    releaseOpen.value = false
    toast.ok(`Objava revizije #${r.number} je pokrenuta`)
    await router.push(`/objave/${started.id}`)
  }
}
</script>

<template>
  <div class="page">
    <RouterLink to="/politike" class="back-link"><Icon name="arrow-right" />Politike i objave</RouterLink>

    <DataState :loading="revision.loading.value" :error="revision.error.value" :rows="6" @retry="revision.reload()">
      <template v-if="rev">
        <header class="page-head">
          <div>
            <div class="page-title-row">
              <h1>Revizija #{{ rev.number }}</h1>
              <StatusBadge :tone="revisionStateTone(rev.state)" :icon="rev.state === 'active' ? 'check' : undefined">{{ revisionStateLabel(rev.state) }}</StatusBadge>
            </div>
            <p class="lead">{{ rev.summary || 'Revizija nema sažetak.' }}</p>
          </div>
          <div class="row">
            <button v-if="canApprove" type="button" class="btn btn-primary" @click="approveOpen = true"><Icon name="check-circle" />Odobri</button>
            <button v-if="canRelease" type="button" class="btn btn-primary" :disabled="!!inProgress" @click="releaseOpen = true"><Icon name="play" />Objavi postepeno</button>
          </div>
        </header>

        <div v-if="canRelease && inProgress" class="callout is-warn">
          <Icon name="clock" />
          <div>Objava revizije #{{ inProgress.policy.number }} je još u toku. Nova objava može da počne kada se ona završi ili zaustavi. <RouterLink :to="`/objave/${inProgress.id}`">Otvori objavu</RouterLink></div>
        </div>

        <div class="grid cols-main">
          <section class="card">
            <div class="tabs" role="tablist" aria-label="Sadržaj revizije">
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'diff'" @click="tab = 'diff'">Izmene</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'simulation'" @click="tab = 'simulation'">Simulacija</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'source'" @click="tab = 'source'">Izvor</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'issues'" @click="tab = 'issues'">
                Provera <span v-if="rev.issues?.length" class="count">{{ rev.issues.length }}</span>
              </button>
            </div>
            <div class="card-body" role="tabpanel">
              <div v-if="tab === 'diff'" class="stack">
                <div class="row">
                  <label class="row row-tight" for="base">
                    <span class="label">Poredi sa</span>
                    <select id="base" class="select select-sm base" :value="baseNumber ?? ''" @change="baseChoice = Number(($event.target as HTMLSelectElement).value) || null">
                      <option v-if="baseNumber === null" value="">—</option>
                      <template v-for="r in revisions.data.value?.revisions" :key="r.number">
                        <option v-if="r.number !== rev.number" :value="r.number">#{{ r.number }} — {{ revisionStateLabel(r.state).toLowerCase() }}</option>
                      </template>
                    </select>
                  </label>
                </div>
                <DataState :loading="base.loading.value" :error="base.error.value" :empty="!base.data.value" compact icon="doc" empty-title="Nema revizije za poređenje" empty-text="Ovo je prva revizija u okruženju; ceo izvor je na kartici „Izvor”." @retry="base.reload()">
                  <DiffView v-if="base.data.value" :before="base.data.value.source ?? ''" :after="rev.source ?? ''" />
                </DataState>
              </div>

              <div v-else-if="tab === 'simulation'" class="stack">
                <div class="spread">
                  <p class="muted small grow">Ponavlja zabeležene odluke nad ovom revizijom i poredi ih sa aktivnom politikom. Ništa se ne menja.</p>
                  <button type="button" class="btn btn-sm" :disabled="simulating.busy.value" @click="simulate">
                    <span v-if="simulating.busy.value" class="spinner" /><Icon v-else name="play" />{{ simulation ? 'Ponovi simulaciju' : 'Pokreni simulaciju' }}
                  </button>
                </div>
                <ErrorNote :error="simulating.error.value" />
                <SimulationReport v-if="simulation" :report="simulation.report" />
              </div>

              <pre v-else-if="tab === 'source'" class="code source" tabindex="0">{{ rev.source }}</pre>

              <div v-else>
                <IssueList v-if="rev.issues?.length" :issues="rev.issues" />
                <p v-else class="muted small">Provera pri predlaganju nije ostavila nijednu primedbu.</p>
              </div>
            </div>
          </section>

          <div class="stack stack-lg">
            <section class="card">
              <header class="card-head"><h2>O reviziji</h2></header>
              <div class="card-body">
                <dl class="kv">
                  <dt>Autor</dt>
                  <dd><Who :subject="rev.author" /></dd>
                  <dt>Predložena</dt>
                  <dd><TimeText :at="rev.createdAt" mode="datetime" /></dd>
                  <dt>Hash sadržaja</dt>
                  <dd><code class="hash wrap">{{ rev.hash }}</code></dd>
                  <dt>Okruženje</dt>
                  <dd>{{ rev.environment }}</dd>
                </dl>
              </div>
            </section>

            <section class="card">
              <header class="card-head">
                <div>
                  <h2>Odobrenja</h2>
                  <div class="sub">Odobrava osoba koja nije autor; odobrenje važi samo za ovaj hash.</div>
                </div>
              </header>
              <ul v-if="rev.approvals.length" class="approvals">
                <li v-for="a in rev.approvals" :key="a.approver + a.at">
                  <div class="spread">
                    <Who :subject="a.approver" />
                    <span class="muted small"><TimeText :at="a.at" mode="datetime" /></span>
                  </div>
                  <div class="muted small">{{ roleLabel(a.role) }} · hash <HashText :value="a.hash" /></div>
                  <p v-if="a.comment" class="comment">{{ a.comment }}</p>
                </li>
              </ul>
              <div v-else class="state compact">
                <span class="state-icon"><Icon name="users" /></span>
                <p>Reviziju još niko nije odobrio. Bez odobrenja druge osobe ne može da se objavi.</p>
              </div>
              <div v-if="session.hasRole(ROLE.reviewer) && isAuthor" class="card-foot">Vi ste autor ove revizije, pa je ne možete odobriti.</div>
            </section>

            <section class="card">
              <header class="card-head"><h2>Objave ove revizije</h2></header>
              <ul v-if="myReleases.length" class="approvals">
                <li v-for="r in myReleases" :key="r.id">
                  <div class="spread">
                    <StatusBadge :tone="releaseStateTone(r.state)">{{ releaseStateLabel(r.state) }}</StatusBadge>
                    <RouterLink :to="`/objave/${r.id}`" class="small">Otvori objavu</RouterLink>
                  </div>
                  <div class="muted small">pokrenuo {{ r.createdBy }} · <TimeText :at="r.createdAt" mode="datetime" /></div>
                </li>
              </ul>
              <div v-else class="state compact"><p>Ova revizija još nije objavljivana.</p></div>
            </section>
          </div>
        </div>

        <AppDialog :open="approveOpen" :title="`Odobri reviziju #${rev.number}`" @close="approveOpen = false">
          <form @submit.prevent="approve">
            <div class="dialog-body">
              <p class="small">Odobravate tačno ovaj sadržaj. Ako se revizija promeni, odobrenje za nju ne važi.</p>
              <dl class="kv">
                <dt>Autor</dt>
                <dd>{{ rev.author }}</dd>
                <dt>Hash sadržaja</dt>
                <dd><code class="hash wrap">{{ rev.hash }}</code></dd>
              </dl>
              <label class="field">
                <span class="label">Komentar</span>
                <textarea v-model="comment" class="textarea" rows="3" required placeholder="Šta ste proverili" />
              </label>
              <ErrorNote :error="approving.error.value" />
            </div>
            <footer class="dialog-foot">
              <button type="button" class="btn" @click="approveOpen = false">Odustani</button>
              <button type="submit" class="btn btn-primary" :disabled="approving.busy.value || !comment.trim()"><span v-if="approving.busy.value" class="spinner" />Odobri reviziju</button>
            </footer>
          </form>
        </AppDialog>

        <AppDialog :open="releaseOpen" :title="`Objavi reviziju #${rev.number}`" @close="releaseOpen = false">
          <form @submit.prevent="release">
            <div class="dialog-body">
              <p class="small">Revizija se uvodi po fazama. Sledeća faza počinje kada sve instance iz tekuće potvrde paket i istekne period posmatranja; objava se sama zaustavlja ako instanca odbije paket ili prestane da se javlja.</p>
              <dl class="kv">
                <dt>Zamenjuje</dt>
                <dd>{{ stable ? `aktivnu reviziju #${stable.number}` : 'ništa — ovo je prva objava' }}</dd>
                <dt>Hash sadržaja</dt>
                <dd><code class="hash wrap">{{ rev.hash }}</code></dd>
              </dl>
              <label class="field">
                <span class="label">Faze (procenat instanci)</span>
                <input v-model="stagesText" class="input" inputmode="numeric" :aria-invalid="!stagesValid" />
                <span v-if="!stagesValid" class="field-error">Faze su rastući procenti koji se završavaju sa 100, npr. 5, 25, 100.</span>
                <span v-else class="hint">Rastući procenti, poslednji je 100.</span>
              </label>
              <label class="field">
                <span class="label">Napomena <span class="optional">(opciono)</span></span>
                <textarea v-model="note" class="textarea" rows="2" placeholder="Plan objave i povratka" />
              </label>
              <ErrorNote :error="releasing.error.value" />
              <ul v-if="breaks.length" class="breaks">
                <li v-for="b in breaks" :key="b">{{ b }}</li>
              </ul>
            </div>
            <footer class="dialog-foot">
              <button type="button" class="btn" @click="releaseOpen = false">Odustani</button>
              <button type="submit" class="btn btn-primary" :disabled="releasing.busy.value || !stagesValid"><span v-if="releasing.busy.value" class="spinner" />Pokreni objavu</button>
            </footer>
          </form>
        </AppDialog>
      </template>
    </DataState>
  </div>
</template>

<style scoped>
.tabs {
  padding: 0 var(--s3);
}
.base {
  width: auto;
  min-width: 190px;
}
.source {
  max-height: 70vh;
}
.hash.wrap {
  white-space: normal;
  overflow-wrap: anywhere;
}
.approvals {
  display: flex;
  flex-direction: column;
}
.approvals li {
  padding: var(--s3) var(--s5);
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.approvals li + li {
  border-top: 1px solid var(--border);
}
.comment {
  font-size: var(--text-sm);
  color: var(--text-2);
  padding-left: var(--s3);
  border-left: 2px solid var(--border-strong);
  margin-top: 4px;
}
.breaks {
  list-style: disc;
  padding-left: 20px;
  font-size: var(--text-sm);
}
</style>
