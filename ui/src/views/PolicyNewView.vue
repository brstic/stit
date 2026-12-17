<script setup lang="ts">
import { ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ROLE, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import DiffView from '@/components/DiffView.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import Icon from '@/components/Icon.vue'
import IssueList from '@/components/IssueList.vue'
import PolicyEditor from '@/components/PolicyEditor.vue'
import SimulationReport from '@/components/SimulationReport.vue'
import ValidationResult from '@/components/ValidationResult.vue'
import { usePolicyDraft } from '@/composables/policyDraft'
import { toast } from '@/composables/ui'

const router = useRouter()
const d = usePolicyDraft()
void d.load()

const canPropose = session.hasRole(ROLE.owner)
type Tab = 'diff' | 'validation' | 'simulation'
const tab = ref<Tab>('diff')

async function validate() {
  tab.value = 'validation'
  await d.validate()
}
async function simulate() {
  tab.value = 'simulation'
  await d.simulate()
}
async function save() {
  if (await d.save()) toast.ok('Nacrt je sačuvan', 'Vide ga i ostali sa pristupom ovom okruženju.')
}
async function propose() {
  const r = await d.propose()
  if (!r) return
  toast.ok(r.existed ? `Revizija #${r.number} već postoji sa istim sadržajem` : `Revizija #${r.number} je predložena`, 'Sada je odobrava osoba koja nije autor.')
  await router.push(`/politike/${r.number}`)
}
</script>

<template>
  <div class="page">
    <RouterLink to="/politike" class="back-link"><Icon name="arrow-right" />Politike i objave</RouterLink>
    <header class="page-head">
      <div>
        <h1>Nova revizija politike</h1>
        <p class="lead">Izmenite politiku, proverite je i pogledajte šta bi promenila nad zabeleženim odlukama pre nego što je predložite.</p>
      </div>
    </header>

    <DataState :loading="d.loading.value" :error="d.loadError.value" :rows="8" @retry="d.load()">
      <div class="grid work">
        <section class="card">
          <header class="card-head">
            <div>
              <h2 id="editor-title">Izvor politike</h2>
              <div class="sub">
                <template v-if="d.draftVersion.value !== 'create'">Nacrt v{{ d.draftVersion.value }}<template v-if="d.draftBy.value"> · poslednji menjao {{ d.draftBy.value }}</template></template>
                <template v-else-if="d.stable.value">Polazi od aktivne revizije #{{ d.stable.value.number }}</template>
                <template v-else>Nijedna politika još nije objavljena</template>
                <template v-if="d.unsaved.value"> · ima nesačuvanih izmena</template>
              </div>
            </div>
            <div class="row row-tight">
              <button v-if="d.stable.value && d.changedFromStable.value" type="button" class="btn btn-ghost btn-sm" @click="d.resetToStable()">Vrati na aktivnu</button>
              <button type="button" class="btn btn-sm" :disabled="d.saving.busy.value || !d.unsaved.value" @click="save"><span v-if="d.saving.busy.value" class="spinner" />Sačuvaj nacrt</button>
            </div>
          </header>
          <div class="card-body stack">
            <ErrorNote :error="d.saving.error.value" />
            <PolicyEditor v-model="d.source.value" labelledby="editor-title" :rows="30" />
            <div class="row">
              <button type="button" class="btn" :disabled="d.validating.busy.value || !d.source.value" @click="validate"><span v-if="d.validating.busy.value" class="spinner" /><Icon v-else name="check-circle" />Proveri</button>
              <button type="button" class="btn" :disabled="d.simulating.busy.value || !d.source.value" @click="simulate"><span v-if="d.simulating.busy.value" class="spinner" /><Icon v-else name="play" />Simuliraj</button>
            </div>
          </div>
        </section>

        <div class="stack stack-lg">
          <section class="card">
            <div class="tabs" role="tablist" aria-label="Rezultati">
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'diff'" @click="tab = 'diff'">Izmene</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'validation'" @click="tab = 'validation'">Provera</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'simulation'" @click="tab = 'simulation'">Simulacija</button>
            </div>
            <div class="card-body" role="tabpanel">
              <template v-if="tab === 'diff'">
                <DiffView v-if="d.stable.value" :before="d.stable.value.source ?? ''" :after="d.source.value" />
                <p v-else class="muted small">Nema aktivne revizije sa kojom bi se izmene uporedile.</p>
              </template>
              <template v-else-if="tab === 'validation'">
                <ErrorNote :error="d.validating.error.value" />
                <div v-if="d.validation.value" class="stack">
                  <div v-if="!d.validationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>Izvor je menjan posle ove provere. Pokrenite je ponovo.</div></div>
                  <ValidationResult :result="d.validation.value" />
                </div>
                <p v-else-if="!d.validating.error.value" class="muted small">Provera još nije pokrenuta. Dugme „Proveri” šalje izvor kontrolnoj ravni; ništa se ne čuva.</p>
              </template>
              <template v-else>
                <ErrorNote :error="d.simulating.error.value" />
                <div v-if="d.simulation.value" class="stack">
                  <div v-if="!d.simulationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>Izvor je menjan posle ove simulacije. Pokrenite je ponovo.</div></div>
                  <SimulationReport :report="d.simulation.value.report" />
                </div>
                <p v-else-if="!d.simulating.error.value" class="muted small">Simulacija ponavlja zabeležene odluke nad ovim izvorom i pokazuje šta bi se promenilo. Ništa se ne objavljuje.</p>
              </template>
            </div>
          </section>

          <section class="card">
            <header class="card-head"><h2>Predlog</h2></header>
            <form class="card-body stack" @submit.prevent="propose">
              <label class="field">
                <span class="label">Sažetak promene</span>
                <textarea v-model="d.summary.value" class="textarea" rows="2" required placeholder="Šta se menja i zašto — ovo čita osoba koja odobrava" />
              </label>
              <ErrorNote :error="d.proposing.error.value" />
              <IssueList v-if="d.proposalIssues.value.length" :issues="d.proposalIssues.value" />
              <div class="row">
                <button type="submit" class="btn btn-primary" :disabled="!canPropose || d.proposing.busy.value || !d.source.value || !d.summary.value.trim()">
                  <span v-if="d.proposing.busy.value" class="spinner" />Predloži reviziju
                </button>
                <span v-if="!canPropose" class="muted small">Reviziju predlaže vlasnik servisa.</span>
                <span v-else class="muted small">Predlog ništa ne objavljuje: čeka odobrenje druge osobe.</span>
              </div>
            </form>
          </section>
        </div>
      </div>
    </DataState>
  </div>
</template>

<style scoped>
.work {
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  align-items: start;
}
@media (max-width: 1180px) {
  .work {
    grid-template-columns: minmax(0, 1fr);
  }
}
.tabs {
  padding: 0 var(--s3);
}
</style>
