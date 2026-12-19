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
  if (await d.save()) toast.ok('Draft saved', 'Others with access to this environment can see it.')
}
async function propose() {
  const r = await d.propose()
  if (!r) return
  toast.ok(r.existed ? `Revision #${r.number} already exists with the same content` : `Revision #${r.number} proposed`, 'Now someone other than the author approves it.')
  await router.push(`/policies/${r.number}`)
}
</script>

<template>
  <div class="page">
    <RouterLink to="/policies" class="back-link"><Icon name="arrow-right" />Policies and releases</RouterLink>
    <header class="page-head">
      <div>
        <h1>New policy revision</h1>
        <p class="lead">Change the policy, check it and see what it would change in recorded decisions before you propose it.</p>
      </div>
    </header>

    <DataState :loading="d.loading.value" :error="d.loadError.value" :rows="8" @retry="d.load()">
      <div class="grid work">
        <section class="card">
          <header class="card-head">
            <div>
              <h2 id="editor-title">Policy source</h2>
              <div class="sub">
                <template v-if="d.draftVersion.value !== 'create'">Draft v{{ d.draftVersion.value }}<template v-if="d.draftBy.value"> · last changed by {{ d.draftBy.value }}</template></template>
                <template v-else-if="d.stable.value">Based on the active revision #{{ d.stable.value.number }}</template>
                <template v-else>No policy has been published yet</template>
                <template v-if="d.unsaved.value"> · has unsaved changes</template>
              </div>
            </div>
            <div class="row row-tight">
              <button v-if="d.stable.value && d.changedFromStable.value" type="button" class="btn btn-ghost btn-sm" @click="d.resetToStable()">Reset to active</button>
              <button type="button" class="btn btn-sm" :disabled="d.saving.busy.value || !d.unsaved.value" @click="save"><span v-if="d.saving.busy.value" class="spinner" />Save draft</button>
            </div>
          </header>
          <div class="card-body stack">
            <ErrorNote :error="d.saving.error.value" />
            <PolicyEditor v-model="d.source.value" labelledby="editor-title" :rows="30" />
            <div class="row">
              <button type="button" class="btn" :disabled="d.validating.busy.value || !d.source.value" @click="validate"><span v-if="d.validating.busy.value" class="spinner" /><Icon v-else name="check-circle" />Check</button>
              <button type="button" class="btn" :disabled="d.simulating.busy.value || !d.source.value" @click="simulate"><span v-if="d.simulating.busy.value" class="spinner" /><Icon v-else name="play" />Simulate</button>
            </div>
          </div>
        </section>

        <div class="stack stack-lg">
          <section class="card">
            <div class="tabs" role="tablist" aria-label="Results">
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'diff'" @click="tab = 'diff'">Changes</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'validation'" @click="tab = 'validation'">Check</button>
              <button type="button" role="tab" class="tab" :aria-selected="tab === 'simulation'" @click="tab = 'simulation'">Simulation</button>
            </div>
            <div class="card-body" role="tabpanel">
              <template v-if="tab === 'diff'">
                <DiffView v-if="d.stable.value" :before="d.stable.value.source ?? ''" :after="d.source.value" />
                <p v-else class="muted small">There is no active revision to compare the changes with.</p>
              </template>
              <template v-else-if="tab === 'validation'">
                <ErrorNote :error="d.validating.error.value" />
                <div v-if="d.validation.value" class="stack">
                  <div v-if="!d.validationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>The source has changed since this check. Run it again.</div></div>
                  <ValidationResult :result="d.validation.value" />
                </div>
                <p v-else-if="!d.validating.error.value" class="muted small">The check has not been run yet. The “Check” button sends the source to the control plane; nothing is saved.</p>
              </template>
              <template v-else>
                <ErrorNote :error="d.simulating.error.value" />
                <div v-if="d.simulation.value" class="stack">
                  <div v-if="!d.simulationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>The source has changed since this simulation. Run it again.</div></div>
                  <SimulationReport :report="d.simulation.value.report" />
                </div>
                <p v-else-if="!d.simulating.error.value" class="muted small">The simulation replays recorded decisions against this source and shows what would change. Nothing is released.</p>
              </template>
            </div>
          </section>

          <section class="card">
            <header class="card-head"><h2>Proposal</h2></header>
            <form class="card-body stack" @submit.prevent="propose">
              <label class="field">
                <span class="label">Change summary</span>
                <textarea v-model="d.summary.value" class="textarea" rows="2" required placeholder="What changes and why — the approver reads this" />
              </label>
              <ErrorNote :error="d.proposing.error.value" />
              <IssueList v-if="d.proposalIssues.value.length" :issues="d.proposalIssues.value" />
              <div class="row">
                <button type="submit" class="btn btn-primary" :disabled="!canPropose || d.proposing.busy.value || !d.source.value || !d.summary.value.trim()">
                  <span v-if="d.proposing.busy.value" class="spinner" />Propose revision
                </button>
                <span v-if="!canPropose" class="muted small">Revisions are proposed by a service owner.</span>
                <span v-else class="muted small">A proposal releases nothing: it waits for approval by a second person.</span>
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
