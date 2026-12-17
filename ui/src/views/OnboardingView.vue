<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'
import { api, ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import DiffView from '@/components/DiffView.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import IssueList from '@/components/IssueList.vue'
import PolicyEditor from '@/components/PolicyEditor.vue'
import RolloutStages from '@/components/RolloutStages.vue'
import SimulationReport from '@/components/SimulationReport.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import ValidationResult from '@/components/ValidationResult.vue'
import Who from '@/components/Who.vue'
import { usePolicyDraft } from '@/composables/policyDraft'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { findingKindLabel, instanceKindLabel, releaseStateLabel, releaseStateTone, revisionStateLabel, revisionStateTone, roleLabel, severityLabel, severityTone } from '@/lib/labels'

const route = useRoute()
const router = useRouter()

const steps = [
  { key: 'inventar', title: 'Inventar', who: '', lead: 'Šta instance vide na svojim hostovima' },
  { key: 'politika', title: 'Politika', who: ROLE.owner, lead: 'Opis servisa, procesa i pravila' },
  { key: 'provera', title: 'Provera', who: ROLE.owner, lead: 'Da li je politika ispravna' },
  { key: 'simulacija', title: 'Simulacija', who: ROLE.owner, lead: 'Šta bi promenila' },
  { key: 'predlog', title: 'Predlog', who: ROLE.owner, lead: 'Revizija sa sažetkom' },
  { key: 'odobrenje', title: 'Odobrenje', who: ROLE.reviewer, lead: 'Druga osoba potvrđuje' },
  { key: 'objava', title: 'Objava', who: ROLE.operator, lead: 'Postepeno, uz potvrde instanci' },
] as const
type StepKey = (typeof steps)[number]['key']

const step = computed<number>(() => {
  const i = steps.findIndex((s) => s.key === route.query.korak)
  return i >= 0 ? i : 0
})
const current = computed(() => steps[step.value]!)
const revisionNumber = computed(() => {
  const n = Number(route.query.revizija)
  return Number.isInteger(n) && n > 0 ? n : undefined
})
function go(i: number, extra: Record<string, string> = {}) {
  const q: Record<string, string> = { korak: steps[Math.max(0, Math.min(steps.length - 1, i))]!.key }
  if (revisionNumber.value) q.revizija = String(revisionNumber.value)
  void router.push({ path: '/uvodjenje', query: { ...q, ...extra } })
}

// ---- 1: inventory -----------------------------------------------------------------
const instances = useLoad(() => api.instances())
const findings = useLoad(() => api.findings())
const services = useLoad(() => api.services())
const withInventory = computed(() => (instances.data.value?.instances ?? []).filter((i) => i.hasInventory))
const withoutInventory = computed(() => (instances.data.value?.instances ?? []).filter((i) => !i.hasInventory && i.kind === 'agent'))

// ---- 2–5: the policy on its way to a proposal ----------------------------------------
const d = usePolicyDraft()
void d.load()
const canPropose = session.hasRole(ROLE.owner)
async function save() {
  if (await d.save()) toast.ok('Nacrt je sačuvan')
}
async function propose() {
  const r = await d.propose()
  if (!r) return
  toast.ok(r.existed ? `Revizija #${r.number} već postoji sa istim sadržajem` : `Revizija #${r.number} je predložena`)
  go(5, { revizija: String(r.number) })
}

// ---- 6–7: the proposed revision -------------------------------------------------------
const revision = useLoad(() => (revisionNumber.value ? api.revision(revisionNumber.value) : Promise.resolve(null)), { watch: revisionNumber, poll: () => (step.value >= 5 && revisionNumber.value ? 6000 : 0) })
const releases = useLoad(() => api.releases(), { poll: () => (step.value === 6 ? 5000 : 0) })
const rev = computed(() => revision.data.value)
const me = computed(() => session.state.me?.subject ?? '')
const approved = computed(() => (rev.value?.approvals.length ?? 0) > 0)
const canApprove = computed(() => session.hasRole(ROLE.reviewer) && !!rev.value && rev.value.author !== me.value && !rev.value.approvals.some((a) => a.approver === me.value))
const comment = ref('')
const approving = useAction()
async function approve() {
  const r = rev.value
  if (!r) return
  const done = await approving.run(async () => api.approve(r.number, { hash: r.hash, comment: comment.value.trim(), signature: await session.approvalSignature(r.hash) }))
  if (done) {
    comment.value = ''
    toast.ok(`Revizija #${r.number} je odobrena`)
    await revision.reload()
  }
}

const release = computed(() => (releases.data.value?.releases ?? []).find((r) => r.policy.number === revisionNumber.value))
const otherRolling = computed(() => (releases.data.value?.releases ?? []).find((r) => r.state === 'rolling' && r.policy.number !== revisionNumber.value))
const stable = computed(() => releases.data.value?.rollout.stable)
const canRelease = computed(() => session.hasRole(ROLE.operator))
const releasing = useAction()
async function startRelease() {
  const r = rev.value
  if (!r) return
  const started = await releasing.run(() => api.startRelease({ revision: r.number, hash: r.hash, expectedStable: stable.value?.number, stages: [5, 25, 100] }))
  if (started) {
    toast.ok(`Objava revizije #${r.number} je pokrenuta`)
    await Promise.all([releases.reload(), revision.reload()])
  }
}

// ---- what each step needs before the next one -------------------------------------------
const done = computed<Record<StepKey, boolean>>(() => ({
  inventar: !!instances.data.value && !!findings.data.value,
  politika: d.source.value.trim() !== '',
  provera: d.validationCurrent.value && !!d.validation.value?.valid,
  simulacija: d.simulationCurrent.value,
  predlog: !!revisionNumber.value,
  odobrenje: approved.value,
  objava: release.value?.state === 'completed',
}))
const blocked = computed(() => {
  switch (current.value.key) {
    case 'politika':
      return done.value.politika ? '' : 'Politika je prazna.'
    case 'provera':
      return done.value.provera ? '' : 'Pokrenite proveru; nastavlja se samo sa ispravnom politikom.'
    case 'simulacija':
      return done.value.simulacija ? '' : 'Pokrenite simulaciju nad ovim izvorom.'
    case 'predlog':
      return done.value.predlog ? '' : 'Predložite reviziju da biste nastavili.'
    case 'odobrenje':
      return done.value.odobrenje ? '' : 'Revizija čeka odobrenje.'
    default:
      return ''
  }
})
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Čarobnjak za uvođenje</h1>
        <p class="lead">Od onoga što instance vide do prve objavljene politike. Svaki korak poziva kontrolnu ravan; ništa se ne preskače i ništa se ne podrazumeva.</p>
      </div>
    </header>

    <div class="wizard">
      <nav class="steps" aria-label="Koraci uvođenja">
        <ol>
          <li v-for="(s, i) in steps" :key="s.key">
            <button type="button" class="step" :class="{ 'is-current': i === step, 'is-done': done[s.key] }" :aria-current="i === step ? 'step' : undefined" @click="go(i)">
              <span class="step-num"><Icon v-if="done[s.key]" name="check" /><template v-else>{{ i + 1 }}</template></span>
              <span class="step-text">
                <span class="step-title">{{ s.title }}</span>
                <span class="step-lead">{{ s.lead }}</span>
              </span>
            </button>
          </li>
        </ol>
      </nav>

      <section class="card panel">
        <header class="card-head">
          <div>
            <div class="eyebrow">Korak {{ step + 1 }} od {{ steps.length }}</div>
            <h2 class="panel-title">{{ current.title }}</h2>
          </div>
          <span v-if="current.who" class="tag" :class="{ 'is-info': session.hasRole(current.who) }">Radi: {{ roleLabel(current.who).toLowerCase() }}</span>
        </header>

        <!-- 1 ------------------------------------------------------------------- -->
        <div v-if="current.key === 'inventar'" class="card-body stack stack-lg">
          <p class="small intro">Agenti prijavljuju šta na hostu sluša i koji procesi rade. Iz toga kontrolna ravan izvodi nalaze: puteve koji zaobilaze zaštitu. Politika se piše prema onome što zaista postoji.</p>
          <DataState :loading="instances.loading.value || findings.loading.value" :error="instances.error.value ?? findings.error.value" :rows="4" @retry="(instances.reload(), findings.reload())">
            <div class="facts">
              <div>
                <span class="n">{{ instances.data.value?.instances.length ?? 0 }}</span>
                <span class="l">instanci se javilo</span>
              </div>
              <div>
                <span class="n">{{ withInventory.length }}</span>
                <span class="l">prijavilo inventar</span>
              </div>
              <div>
                <span class="n">{{ services.data.value?.services.length ?? '—' }}</span>
                <span class="l">servisa u aktivnoj politici</span>
              </div>
              <div :class="{ danger: (findings.data.value?.findings.length ?? 0) > 0 }">
                <span class="n">{{ findings.data.value?.findings.length ?? 0 }}</span>
                <span class="l">nalaza</span>
              </div>
            </div>

            <div v-if="!instances.data.value?.instances.length" class="callout is-warn">
              <Icon name="server" />
              <div><strong>Nijedna instanca se još nije javila.</strong> Instalirajte agenta na host servisa i konektor u njegov segment; kada se sinhronizuju, pojaviće se ovde.</div>
            </div>
            <template v-else>
              <div class="stack stack-sm">
                <h3>Instance sa inventarom</h3>
                <div v-if="withInventory.length" class="row row-tight">
                  <span v-for="i in withInventory" :key="i.name" class="chip">{{ i.name }} <span class="muted">· {{ instanceKindLabel(i.kind).toLowerCase() }}</span></span>
                </div>
                <p v-else class="muted small">Nijedna instanca nije prijavila inventar.</p>
                <p v-if="withoutInventory.length" class="small">Agenti bez inventara: {{ withoutInventory.map((i) => i.name).join(', ') }}.</p>
              </div>
              <div class="stack stack-sm">
                <h3>Nalazi iz inventara</h3>
                <ul v-if="findings.data.value?.findings.length" class="finding-list">
                  <li v-for="f in findings.data.value.findings" :key="f.id">
                    <StatusBadge :tone="severityTone(f.severity)">{{ severityLabel(f.severity) }}</StatusBadge>
                    <div class="grow">
                      <strong>{{ f.subject }}</strong> — {{ findingKindLabel(f.kind).toLowerCase() }}
                      <div class="muted small">{{ f.detail }}</div>
                    </div>
                  </li>
                </ul>
                <p v-else class="muted small">Prijavljeni inventari ne pokazuju put mimo zaštite.</p>
              </div>
            </template>
            <div class="callout">
              <Icon name="info" />
              <div>Kontrolna ravan ne izlaže sirov inventar (slušaoce i procese po hostu), pa ga konzola ne prikazuje: ovde su samo instance koje su ga prijavile i nalazi izvedeni iz njega.</div>
            </div>
          </DataState>
        </div>

        <!-- 2 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'politika'" class="card-body stack">
          <DataState :loading="d.loading.value" :error="d.loadError.value" :rows="8" @retry="d.load()">
            <div class="spread">
              <p class="small intro grow">
                <template v-if="d.draftVersion.value !== 'create'">Nastavljate nacrt (verzija {{ d.draftVersion.value }}<template v-if="d.draftBy.value">, poslednji menjao {{ d.draftBy.value }}</template>).</template>
                <template v-else-if="d.stable.value">Polazna tačka je aktivna revizija #{{ d.stable.value.number }}. Izmenite je prema inventaru.</template>
                <template v-else>Još nema objavljene politike. Opišite servise, procese i pravila pristupa.</template>
              </p>
              <div class="row row-tight">
                <button v-if="d.stable.value && d.changedFromStable.value" type="button" class="btn btn-ghost btn-sm" @click="d.resetToStable()">Vrati na aktivnu</button>
                <button type="button" class="btn btn-sm" :disabled="d.saving.busy.value || !d.unsaved.value" @click="save"><span v-if="d.saving.busy.value" class="spinner" />Sačuvaj nacrt</button>
              </div>
            </div>
            <ErrorNote :error="d.saving.error.value" />
            <PolicyEditor v-model="d.source.value" :rows="22" />
            <details v-if="d.stable.value && d.changedFromStable.value" class="disclosure" open>
              <summary>Izmene u odnosu na aktivnu reviziju #{{ d.stable.value.number }}</summary>
              <div class="disclosed"><DiffView :before="d.stable.value.source ?? ''" :after="d.source.value" /></div>
            </details>
          </DataState>
        </div>

        <!-- 3 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'provera'" class="card-body stack">
          <div class="spread">
            <p class="small intro grow">Kontrolna ravan prevodi izvor i proverava ga: nepoznata polja, servise bez vlasnika, pravila koja ništa ne pokrivaju. Ništa se ne čuva.</p>
            <button type="button" class="btn btn-primary" :disabled="d.validating.busy.value || !d.source.value" @click="d.validate()">
              <span v-if="d.validating.busy.value" class="spinner" /><Icon v-else name="check-circle" />{{ d.validation.value ? 'Proveri ponovo' : 'Proveri politiku' }}
            </button>
          </div>
          <ErrorNote :error="d.validating.error.value" />
          <template v-if="d.validation.value">
            <div v-if="!d.validationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>Izvor je menjan posle ove provere. Pokrenite je ponovo.</div></div>
            <ValidationResult :result="d.validation.value" />
          </template>
          <div v-else-if="!d.validating.busy.value && !d.validating.error.value" class="state compact">
            <span class="state-icon"><Icon name="check-circle" /></span>
            <p>Provera još nije pokrenuta.</p>
          </div>
        </div>

        <!-- 4 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'simulacija'" class="card-body stack">
          <div class="spread">
            <p class="small intro grow">Zabeležene odluke se ponavljaju nad ovim izvorom. Vidi se ko bi izgubio pristup, ko bi ga dobio i koja pravila nemaju nijednu zabeleženu odluku.</p>
            <button type="button" class="btn btn-primary" :disabled="d.simulating.busy.value || !d.source.value" @click="d.simulate()">
              <span v-if="d.simulating.busy.value" class="spinner" /><Icon v-else name="play" />{{ d.simulation.value ? 'Ponovi simulaciju' : 'Pokreni simulaciju' }}
            </button>
          </div>
          <ErrorNote :error="d.simulating.error.value" />
          <template v-if="d.simulation.value">
            <div v-if="!d.simulationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>Izvor je menjan posle ove simulacije. Pokrenite je ponovo.</div></div>
            <SimulationReport :report="d.simulation.value.report" />
          </template>
          <div v-else-if="!d.simulating.busy.value && !d.simulating.error.value" class="state compact">
            <span class="state-icon"><Icon name="play" /></span>
            <p>Simulacija još nije pokrenuta.</p>
          </div>
        </div>

        <!-- 5 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'predlog'" class="card-body stack">
          <p class="small intro">Predlog pravi reviziju: nepromenljiv sadržaj sa hash-om. Ništa se još ne primenjuje — revizija čeka odobrenje druge osobe.</p>
          <div v-if="revisionNumber && d.proposalCurrent.value" class="callout is-ok">
            <Icon name="check-circle" />
            <div><strong>Revizija #{{ revisionNumber }} je predložena.</strong> <RouterLink :to="`/politike/${revisionNumber}`">Otvori reviziju</RouterLink></div>
          </div>
          <div v-else-if="revisionNumber" class="callout">
            <Icon name="info" />
            <div>Čarobnjak prati reviziju #{{ revisionNumber }}. Novi predlog pravi novu reviziju.</div>
          </div>
          <form class="stack" @submit.prevent="propose">
            <label class="field">
              <span class="label">Sažetak promene</span>
              <textarea v-model="d.summary.value" class="textarea" rows="3" required placeholder="Šta se uvodi i zašto — ovo čita osoba koja odobrava" />
            </label>
            <ErrorNote :error="d.proposing.error.value" />
            <IssueList v-if="d.proposalIssues.value.length" :issues="d.proposalIssues.value" />
            <div class="row">
              <button type="submit" class="btn btn-primary" :disabled="!canPropose || d.proposing.busy.value || !d.source.value || !d.summary.value.trim()"><span v-if="d.proposing.busy.value" class="spinner" />Predloži reviziju</button>
              <span v-if="!canPropose" class="muted small">Reviziju predlaže vlasnik servisa; vaš nalog nema tu ulogu.</span>
            </div>
          </form>
        </div>

        <!-- 6 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'odobrenje'" class="card-body stack">
          <p class="small intro">Reviziju odobrava bezbednosni pregled — osoba koja nije njen autor. Odobrenje se odnosi na tačan sadržaj i potpisuje se ključem odobravaoca.</p>
          <div v-if="!revisionNumber" class="state compact">
            <span class="state-icon"><Icon name="doc" /></span>
            <p>Još nema predložene revizije. Vratite se na korak „Predlog”.</p>
          </div>
          <DataState v-else :loading="revision.loading.value" :error="revision.error.value" :rows="3" @retry="revision.reload()">
            <template v-if="rev">
              <dl class="kv">
                <dt>Revizija</dt>
                <dd><RouterLink :to="`/politike/${rev.number}`">#{{ rev.number }}</RouterLink> <StatusBadge :tone="revisionStateTone(rev.state)">{{ revisionStateLabel(rev.state) }}</StatusBadge></dd>
                <dt>Sažetak</dt>
                <dd>{{ rev.summary || '—' }}</dd>
                <dt>Autor</dt>
                <dd><Who :subject="rev.author" /></dd>
                <dt>Hash sadržaja</dt>
                <dd><HashText :value="rev.hash" :length="16" /></dd>
              </dl>
              <div v-if="rev.approvals.length" class="callout is-ok">
                <Icon name="check-circle" />
                <div>
                  <div v-for="a in rev.approvals" :key="a.approver + a.at"><strong>Odobrio {{ a.approver }}</strong> ({{ roleLabel(a.role).toLowerCase() }}), <TimeText :at="a.at" mode="datetime" /><template v-if="a.comment"> — „{{ a.comment }}”</template></div>
                </div>
              </div>
              <form v-else-if="canApprove" class="stack" @submit.prevent="approve">
                <label class="field">
                  <span class="label">Komentar uz odobrenje</span>
                  <textarea v-model="comment" class="textarea" rows="2" required placeholder="Šta ste proverili" />
                </label>
                <ErrorNote :error="approving.error.value" />
                <div><button type="submit" class="btn btn-primary" :disabled="approving.busy.value || !comment.trim()"><span v-if="approving.busy.value" class="spinner" />Odobri reviziju #{{ rev.number }}</button></div>
              </form>
              <div v-else class="callout is-warn">
                <Icon name="users" />
                <div>
                  <strong>Čeka odobrenje druge osobe.</strong>
                  <template v-if="rev.author === me"> Vi ste autor, pa je ne možete odobriti.</template>
                  <template v-else-if="!session.hasRole(ROLE.reviewer)"> Vaš nalog nema ulogu bezbednosnog pregleda.</template>
                  Ovaj korak se sam osvežava kada odobrenje stigne.
                </div>
              </div>
            </template>
          </DataState>
        </div>

        <!-- 7 ------------------------------------------------------------------- -->
        <div v-else class="card-body stack">
          <p class="small intro">Operater pokreće objavu u fazama: 5%, 25%, pa sve instance. Sledeća faza počinje kada instance iz tekuće potvrde paket; objava se sama zaustavlja ako neka odbije paket ili utihne.</p>
          <div v-if="!revisionNumber" class="state compact">
            <span class="state-icon"><Icon name="doc" /></span>
            <p>Još nema predložene revizije. Vratite se na korak „Predlog”.</p>
          </div>
          <DataState v-else :loading="releases.loading.value || revision.loading.value" :error="releases.error.value ?? revision.error.value" :rows="3" @retry="(releases.reload(), revision.reload())">
            <template v-if="release">
              <div class="spread">
                <span><strong>Objava revizije #{{ release.policy.number }}</strong> <span class="muted small">· pokrenuo {{ release.createdBy }}, <TimeText :at="release.createdAt" /></span></span>
                <StatusBadge :tone="releaseStateTone(release.state)" :icon="release.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(release.state) }}</StatusBadge>
              </div>
              <RolloutStages :release="release" />
              <div v-if="release.state === 'completed'" class="callout is-ok"><Icon name="check-circle" /><div><strong>Politika je objavljena.</strong> Sve instance su potvrdile reviziju #{{ release.policy.number }}; ona je sada aktivna.</div></div>
              <div><RouterLink :to="`/objave/${release.id}`" class="btn btn-sm">Otvori objavu i instance</RouterLink></div>
            </template>
            <template v-else-if="rev">
              <div v-if="!approved" class="callout is-warn"><Icon name="users" /><div>Revizija #{{ rev.number }} još nije odobrena, pa ne može da se objavi.</div></div>
              <div v-else-if="otherRolling" class="callout is-warn">
                <Icon name="clock" />
                <div>Objava revizije #{{ otherRolling.policy.number }} je u toku. Nova može da počne kada se ona završi ili zaustavi. <RouterLink :to="`/objave/${otherRolling.id}`">Otvori objavu</RouterLink></div>
              </div>
              <ErrorNote :error="releasing.error.value" />
              <div class="row">
                <button type="button" class="btn btn-primary" :disabled="!canRelease || !approved || !!otherRolling || releasing.busy.value" @click="startRelease">
                  <span v-if="releasing.busy.value" class="spinner" /><Icon v-else name="play" />Pokreni objavu revizije #{{ rev.number }}
                </button>
                <span v-if="!canRelease" class="muted small">Objavu pokreće operater; vaš nalog nema tu ulogu.</span>
              </div>
            </template>
          </DataState>
        </div>

        <footer class="panel-foot">
          <button type="button" class="btn" :disabled="step === 0" @click="go(step - 1)">Nazad</button>
          <span class="grow hint-next">{{ blocked }}</span>
          <button v-if="step < steps.length - 1" type="button" class="btn btn-primary" :disabled="!!blocked" @click="go(step + 1)">Dalje: {{ steps[step + 1]!.title.toLowerCase() }}<Icon name="arrow-right" /></button>
          <RouterLink v-else to="/" class="btn">Na početnu</RouterLink>
        </footer>
      </section>
    </div>
  </div>
</template>

<style scoped>
.wizard {
  display: grid;
  grid-template-columns: 272px minmax(0, 1fr);
  gap: var(--s6);
  align-items: start;
}
.steps ol {
  display: flex;
  flex-direction: column;
  gap: 2px;
  position: sticky;
  top: 88px;
}
.step {
  position: relative;
  width: 100%;
  display: flex;
  gap: var(--s3);
  align-items: flex-start;
  padding: 10px var(--s3);
  border: 0;
  border-radius: var(--radius-md);
  background: none;
  text-align: left;
}
.step:hover {
  background: var(--surface-3);
}
.step.is-current {
  background: var(--surface);
  box-shadow: var(--shadow-sm), 0 0 0 1px var(--border);
}
.step-num {
  flex: none;
  width: 26px;
  height: 26px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  border: 1.5px solid var(--border-strong);
  color: var(--text-2);
  font-size: var(--text-xs);
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  background: var(--surface);
}
.step-num .icon {
  width: 14px;
  height: 14px;
}
.step.is-done .step-num {
  border-color: var(--brand);
  background: var(--brand);
  color: var(--on-brand);
}
.step.is-current .step-num {
  border-color: var(--brand);
  color: var(--brand-text);
}
.step.is-current.is-done .step-num {
  color: var(--on-brand);
}
li:not(:last-child) .step::after {
  content: '';
  position: absolute;
  left: calc(var(--s3) + 12.5px);
  top: 40px;
  bottom: -8px;
  border-left: 1.5px solid var(--border);
}
.step-text {
  display: flex;
  flex-direction: column;
  line-height: 1.3;
  padding-top: 3px;
}
.step-title {
  font-weight: 600;
  font-size: var(--text-sm);
  color: var(--text-2);
}
.step.is-current .step-title,
.step.is-done .step-title {
  color: var(--text);
}
.step-lead {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.panel-title {
  font-size: var(--text-lg);
}
.intro {
  color: var(--text-2);
  max-width: 78ch;
  text-wrap: pretty;
}
.panel-foot {
  display: flex;
  align-items: center;
  gap: var(--s4);
  padding: var(--s4) var(--s5);
  border-top: 1px solid var(--border);
  background: var(--surface-2);
  border-radius: 0 0 var(--radius-lg) var(--radius-lg);
}
.hint-next {
  text-align: right;
  font-size: var(--text-sm);
  color: var(--text-3);
}
.facts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  overflow: hidden;
}
.facts > div {
  display: flex;
  flex-direction: column;
  padding: var(--s3) var(--s4);
}
.facts > div + div {
  border-left: 1px solid var(--border);
}
.n {
  font-size: var(--text-2xl);
  font-weight: 650;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}
.danger .n {
  color: var(--danger);
}
.l {
  font-size: var(--text-xs);
  color: var(--text-2);
}
h3 {
  font-size: var(--text-sm);
}
.finding-list {
  display: flex;
  flex-direction: column;
  gap: var(--s3);
}
.finding-list li {
  display: flex;
  gap: var(--s3);
  align-items: flex-start;
  font-size: var(--text-sm);
}
.disclosed {
  margin-top: var(--s3);
}
.card-body :deep(.skeletons) {
  padding: 0;
}
@media (max-width: 1023px) {
  .wizard {
    grid-template-columns: minmax(0, 1fr);
  }
  .steps ol {
    position: static;
    flex-direction: row;
    overflow-x: auto;
    padding-bottom: var(--s2);
  }
  .step {
    width: auto;
    white-space: nowrap;
  }
  .step-lead,
  li:not(:last-child) .step::after {
    display: none;
  }
  .facts {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .facts > div:nth-child(3) {
    border-left: 0;
  }
  .facts > div:nth-child(n + 3) {
    border-top: 1px solid var(--border);
  }
}
</style>
