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
import { wayBack } from '@/lib/rollback'

const route = useRoute()
const router = useRouter()

const steps = [
  { key: 'inventory', title: 'Inventory', who: '', lead: 'What instances see on their hosts' },
  { key: 'policy', title: 'Policy', who: ROLE.owner, lead: 'Services, workloads and rules' },
  { key: 'check', title: 'Check', who: ROLE.owner, lead: 'Whether the policy is valid' },
  { key: 'simulation', title: 'Simulation', who: ROLE.owner, lead: 'What it would change' },
  { key: 'proposal', title: 'Proposal', who: ROLE.owner, lead: 'A revision with a summary' },
  { key: 'approval', title: 'Approval', who: ROLE.reviewer, lead: 'A second person confirms' },
  { key: 'release', title: 'Release', who: ROLE.operator, lead: 'Gradually, with instance confirmations' },
] as const
type StepKey = (typeof steps)[number]['key']

const step = computed<number>(() => {
  const i = steps.findIndex((s) => s.key === route.query.step)
  return i >= 0 ? i : 0
})
const current = computed(() => steps[step.value]!)
const revisionNumber = computed(() => {
  const n = Number(route.query.revision)
  return Number.isInteger(n) && n > 0 ? n : undefined
})
function go(i: number, extra: Record<string, string> = {}) {
  const q: Record<string, string> = { step: steps[Math.max(0, Math.min(steps.length - 1, i))]!.key }
  if (revisionNumber.value) q.revision = String(revisionNumber.value)
  void router.push({ path: '/onboarding', query: { ...q, ...extra } })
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
  if (await d.save()) toast.ok('Draft saved')
}
async function propose() {
  const r = await d.propose()
  if (!r) return
  toast.ok(r.existed ? `Revision #${r.number} already exists with the same content` : `Revision #${r.number} proposed`)
  go(5, { revision: String(r.number) })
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
    toast.ok(`Revision #${r.number} approved`)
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
    toast.ok(`Release of revision #${r.number} started`)
    await Promise.all([releases.reload(), revision.reload()])
  }
}

const back = computed(() => wayBack(current.value.key, { release: release.value, revision: revisionNumber.value, stable: stable.value }))

// ---- what each step needs before the next one -------------------------------------------
const done = computed<Record<StepKey, boolean>>(() => ({
  inventory: !!instances.data.value && !!findings.data.value,
  policy: d.source.value.trim() !== '',
  check: d.validationCurrent.value && !!d.validation.value?.valid,
  simulation: d.simulationCurrent.value,
  proposal: !!revisionNumber.value,
  approval: approved.value,
  release: release.value?.state === 'completed',
}))
const blocked = computed(() => {
  switch (current.value.key) {
    case 'policy':
      return done.value.policy ? '' : 'The policy is empty.'
    case 'check':
      return done.value.check ? '' : 'Run the check; you can continue only with a valid policy.'
    case 'simulation':
      return done.value.simulation ? '' : 'Run the simulation on this source.'
    case 'proposal':
      return done.value.proposal ? '' : 'Propose a revision to continue.'
    case 'approval':
      return done.value.approval ? '' : 'The revision is awaiting approval.'
    default:
      return ''
  }
})
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Onboarding wizard</h1>
        <p class="lead">From what the instances see to the first published policy. Every step calls the control plane; nothing is skipped and nothing is assumed.</p>
      </div>
    </header>

    <div class="wizard">
      <nav class="steps" aria-label="Onboarding steps">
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
            <div class="eyebrow">Step {{ step + 1 }} of {{ steps.length }}</div>
            <h2 class="panel-title">{{ current.title }}</h2>
          </div>
          <span v-if="current.who" class="tag" :class="{ 'is-info': session.hasRole(current.who) }">Done by: {{ roleLabel(current.who).toLowerCase() }}</span>
        </header>

        <!-- 1 ------------------------------------------------------------------- -->
        <div v-if="current.key === 'inventory'" class="card-body stack stack-lg">
          <p class="small intro">Agents report what listens on the host and which workloads run. From this the control plane derives findings: paths that bypass protection. The policy is written for what actually exists.</p>
          <DataState :loading="instances.loading.value || findings.loading.value" :error="instances.error.value ?? findings.error.value" :rows="4" @retry="(instances.reload(), findings.reload())">
            <div class="facts">
              <div>
                <span class="n">{{ instances.data.value?.instances.length ?? 0 }}</span>
                <span class="l">instances reporting</span>
              </div>
              <div>
                <span class="n">{{ withInventory.length }}</span>
                <span class="l">reported an inventory</span>
              </div>
              <div>
                <span class="n">{{ services.data.value?.services.length ?? '—' }}</span>
                <span class="l">services in the active policy</span>
              </div>
              <div :class="{ danger: (findings.data.value?.findings.length ?? 0) > 0 }">
                <span class="n">{{ findings.data.value?.findings.length ?? 0 }}</span>
                <span class="l">findings</span>
              </div>
            </div>

            <div v-if="!instances.data.value?.instances.length" class="callout is-warn">
              <Icon name="server" />
              <div><strong>No instance has reported yet.</strong> Install an agent on the service host and a connector in its segment; once they sync, they appear here.</div>
            </div>
            <template v-else>
              <div class="stack stack-sm">
                <h3>Instances with an inventory</h3>
                <div v-if="withInventory.length" class="row row-tight">
                  <span v-for="i in withInventory" :key="i.name" class="chip">{{ i.name }} <span class="muted">· {{ instanceKindLabel(i.kind).toLowerCase() }}</span></span>
                </div>
                <p v-else class="muted small">No instance has reported an inventory.</p>
                <p v-if="withoutInventory.length" class="small">Agents without an inventory: {{ withoutInventory.map((i) => i.name).join(', ') }}.</p>
              </div>
              <div class="stack stack-sm">
                <h3>Findings from the inventory</h3>
                <ul v-if="findings.data.value?.findings.length" class="finding-list">
                  <li v-for="f in findings.data.value.findings" :key="f.id">
                    <StatusBadge :tone="severityTone(f.severity)">{{ severityLabel(f.severity) }}</StatusBadge>
                    <div class="grow">
                      <strong>{{ f.subject }}</strong> — {{ findingKindLabel(f.kind).toLowerCase() }}
                      <div class="muted small">{{ f.detail }}</div>
                    </div>
                  </li>
                </ul>
                <p v-else class="muted small">The reported inventories show no path that bypasses protection.</p>
              </div>
            </template>
            <div class="callout">
              <Icon name="info" />
              <div>The control plane does not expose the raw inventory (listeners and workloads per host), so the console does not show it: only the instances that reported one and the findings derived from it are shown here.</div>
            </div>
          </DataState>
        </div>

        <!-- 2 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'policy'" class="card-body stack">
          <DataState :loading="d.loading.value" :error="d.loadError.value" :rows="8" @retry="d.load()">
            <div class="spread">
              <p class="small intro grow">
                <template v-if="d.draftVersion.value !== 'create'">You are continuing a draft (version {{ d.draftVersion.value }}<template v-if="d.draftBy.value">, last changed by {{ d.draftBy.value }}</template>).</template>
                <template v-else-if="d.stable.value">The starting point is the active revision #{{ d.stable.value.number }}. Change it to match the inventory.</template>
                <template v-else>No policy has been published yet. Describe the services, workloads and access rules.</template>
              </p>
              <div class="row row-tight">
                <button v-if="d.stable.value && d.changedFromStable.value" type="button" class="btn btn-ghost btn-sm" @click="d.resetToStable()">Reset to active</button>
                <button type="button" class="btn btn-sm" :disabled="d.saving.busy.value || !d.unsaved.value" @click="save"><span v-if="d.saving.busy.value" class="spinner" />Save draft</button>
              </div>
            </div>
            <ErrorNote :error="d.saving.error.value" />
            <PolicyEditor v-model="d.source.value" :rows="22" />
            <details v-if="d.stable.value && d.changedFromStable.value" class="disclosure" open>
              <summary>Changes from the active revision #{{ d.stable.value.number }}</summary>
              <div class="disclosed"><DiffView :before="d.stable.value.source ?? ''" :after="d.source.value" /></div>
            </details>
          </DataState>
        </div>

        <!-- 3 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'check'" class="card-body stack">
          <div class="spread">
            <p class="small intro grow">The control plane compiles the source and checks it: unknown fields, services without an owner, rules that cover nothing. Nothing is saved.</p>
            <button type="button" class="btn btn-primary" :disabled="d.validating.busy.value || !d.source.value" @click="d.validate()">
              <span v-if="d.validating.busy.value" class="spinner" /><Icon v-else name="check-circle" />{{ d.validation.value ? 'Check again' : 'Check policy' }}
            </button>
          </div>
          <ErrorNote :error="d.validating.error.value" />
          <template v-if="d.validation.value">
            <div v-if="!d.validationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>The source has changed since this check. Run it again.</div></div>
            <ValidationResult :result="d.validation.value" />
          </template>
          <div v-else-if="!d.validating.busy.value && !d.validating.error.value" class="state compact">
            <span class="state-icon"><Icon name="check-circle" /></span>
            <p>The check has not been run yet.</p>
          </div>
        </div>

        <!-- 4 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'simulation'" class="card-body stack">
          <div class="spread">
            <p class="small intro grow">Recorded decisions are replayed against this source. It shows who would lose access, who would gain it and which rules have no recorded decision.</p>
            <button type="button" class="btn btn-primary" :disabled="d.simulating.busy.value || !d.source.value" @click="d.simulate()">
              <span v-if="d.simulating.busy.value" class="spinner" /><Icon v-else name="play" />{{ d.simulation.value ? 'Run simulation again' : 'Run simulation' }}
            </button>
          </div>
          <ErrorNote :error="d.simulating.error.value" />
          <template v-if="d.simulation.value">
            <div v-if="!d.simulationCurrent.value" class="callout is-warn"><Icon name="clock" /><div>The source has changed since this simulation. Run it again.</div></div>
            <SimulationReport :report="d.simulation.value.report" />
          </template>
          <div v-else-if="!d.simulating.busy.value && !d.simulating.error.value" class="state compact">
            <span class="state-icon"><Icon name="play" /></span>
            <p>The simulation has not been run yet.</p>
          </div>
        </div>

        <!-- 5 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'proposal'" class="card-body stack">
          <p class="small intro">A proposal creates a revision: immutable content with a hash. Nothing is applied yet — the revision waits for approval by a second person.</p>
          <div v-if="revisionNumber && d.proposalCurrent.value" class="callout is-ok">
            <Icon name="check-circle" />
            <div><strong>Revision #{{ revisionNumber }} has been proposed.</strong> <RouterLink :to="`/policies/${revisionNumber}`">Open revision</RouterLink></div>
          </div>
          <div v-else-if="revisionNumber" class="callout">
            <Icon name="info" />
            <div>The wizard is following revision #{{ revisionNumber }}. A new proposal creates a new revision.</div>
          </div>
          <form class="stack" @submit.prevent="propose">
            <label class="field">
              <span class="label">Change summary</span>
              <textarea v-model="d.summary.value" class="textarea" rows="3" required placeholder="What is introduced and why — the approver reads this" />
            </label>
            <ErrorNote :error="d.proposing.error.value" />
            <IssueList v-if="d.proposalIssues.value.length" :issues="d.proposalIssues.value" />
            <div class="row">
              <button type="submit" class="btn btn-primary" :disabled="!canPropose || d.proposing.busy.value || !d.source.value || !d.summary.value.trim()"><span v-if="d.proposing.busy.value" class="spinner" />Propose revision</button>
              <span v-if="!canPropose" class="muted small">Revisions are proposed by a service owner; your account does not have that role.</span>
            </div>
          </form>
        </div>

        <!-- 6 ------------------------------------------------------------------- -->
        <div v-else-if="current.key === 'approval'" class="card-body stack">
          <p class="small intro">A security reviewer approves the revision — someone who is not its author. The approval applies to the exact content and is signed with the approver's key.</p>
          <div v-if="!revisionNumber" class="state compact">
            <span class="state-icon"><Icon name="doc" /></span>
            <p>No revision has been proposed yet. Go back to the “Proposal” step.</p>
          </div>
          <DataState v-else :loading="revision.loading.value" :error="revision.error.value" :rows="3" @retry="revision.reload()">
            <template v-if="rev">
              <dl class="kv">
                <dt>Revision</dt>
                <dd><RouterLink :to="`/policies/${rev.number}`">#{{ rev.number }}</RouterLink> <StatusBadge :tone="revisionStateTone(rev.state)">{{ revisionStateLabel(rev.state) }}</StatusBadge></dd>
                <dt>Summary</dt>
                <dd>{{ rev.summary || '—' }}</dd>
                <dt>Author</dt>
                <dd><Who :subject="rev.author" /></dd>
                <dt>Content hash</dt>
                <dd><HashText :value="rev.hash" :length="16" /></dd>
              </dl>
              <div v-if="rev.approvals.length" class="callout is-ok">
                <Icon name="check-circle" />
                <div>
                  <div v-for="a in rev.approvals" :key="a.approver + a.at"><strong>Approved by {{ a.approver }}</strong> ({{ roleLabel(a.role).toLowerCase() }}), <TimeText :at="a.at" mode="datetime" /><template v-if="a.comment"> — “{{ a.comment }}”</template></div>
                </div>
              </div>
              <form v-else-if="canApprove" class="stack" @submit.prevent="approve">
                <label class="field">
                  <span class="label">Approval comment</span>
                  <textarea v-model="comment" class="textarea" rows="2" required placeholder="What you checked" />
                </label>
                <ErrorNote :error="approving.error.value" />
                <div><button type="submit" class="btn btn-primary" :disabled="approving.busy.value || !comment.trim()"><span v-if="approving.busy.value" class="spinner" />Approve revision #{{ rev.number }}</button></div>
              </form>
              <div v-else class="callout is-warn">
                <Icon name="users" />
                <div>
                  <strong>Awaiting approval by a second person.</strong>
                  <template v-if="rev.author === me"> You are the author, so you cannot approve it.</template>
                  <template v-else-if="!session.hasRole(ROLE.reviewer)"> Your account does not have the security reviewer role.</template>
                  This step refreshes itself when the approval arrives.
                </div>
              </div>
            </template>
          </DataState>
        </div>

        <!-- 7 ------------------------------------------------------------------- -->
        <div v-else class="card-body stack">
          <p class="small intro">An operator starts the release in stages: 5%, 25%, then all instances. The next stage begins when the instances in the current one confirm the bundle; the release halts by itself if one rejects the bundle, goes silent, refuses more, or if applications fail more or slow down.</p>
          <div v-if="!revisionNumber" class="state compact">
            <span class="state-icon"><Icon name="doc" /></span>
            <p>No revision has been proposed yet. Go back to the “Proposal” step.</p>
          </div>
          <DataState v-else :loading="releases.loading.value || revision.loading.value" :error="releases.error.value ?? revision.error.value" :rows="3" @retry="(releases.reload(), revision.reload())">
            <template v-if="release">
              <div class="spread">
                <span><strong>Release of revision #{{ release.policy.number }}</strong> <span class="muted small">· started by {{ release.createdBy }}, <TimeText :at="release.createdAt" /></span></span>
                <StatusBadge :tone="releaseStateTone(release.state)" :icon="release.state === 'completed' ? 'check' : undefined">{{ releaseStateLabel(release.state) }}</StatusBadge>
              </div>
              <RolloutStages :release="release" />
              <div v-if="release.state === 'completed'" class="callout is-ok"><Icon name="check-circle" /><div><strong>The policy is published.</strong> All instances have confirmed revision #{{ release.policy.number }}; it is now active.</div></div>
              <div><RouterLink :to="`/releases/${release.id}`" class="btn btn-sm">Open release and instances</RouterLink></div>
            </template>
            <template v-else-if="rev">
              <div v-if="!approved" class="callout is-warn"><Icon name="users" /><div>Revision #{{ rev.number }} is not approved yet, so it cannot be released.</div></div>
              <div v-else-if="otherRolling" class="callout is-warn">
                <Icon name="clock" />
                <div>The release of revision #{{ otherRolling.policy.number }} is in progress. A new one can start when it completes or is halted. <RouterLink :to="`/releases/${otherRolling.id}`">Open release</RouterLink></div>
              </div>
              <ErrorNote :error="releasing.error.value" />
              <div class="row">
                <button type="button" class="btn btn-primary" :disabled="!canRelease || !approved || !!otherRolling || releasing.busy.value" @click="startRelease">
                  <span v-if="releasing.busy.value" class="spinner" /><Icon v-else name="play" />Start release of revision #{{ rev.number }}
                </button>
                <span v-if="!canRelease" class="muted small">Releases are started by an operator; your account does not have that role.</span>
              </div>
            </template>
          </DataState>
        </div>

        <div class="card-body way-back">
          <strong class="small">The way back</strong>
          <span class="muted small">{{ back.text }}</span>
          <code v-if="back.command">{{ back.command }}</code>
        </div>

        <footer class="panel-foot">
          <button type="button" class="btn" :disabled="step === 0" @click="go(step - 1)">Back</button>
          <span class="grow hint-next">{{ blocked }}</span>
          <button v-if="step < steps.length - 1" type="button" class="btn btn-primary" :disabled="!!blocked" @click="go(step + 1)">Next: {{ steps[step + 1]!.title.toLowerCase() }}<Icon name="arrow-right" /></button>
          <RouterLink v-else to="/" class="btn">Go to home</RouterLink>
        </footer>
      </section>
    </div>
  </div>
</template>

<style scoped>
.way-back {
  display: flex;
  flex-direction: column;
  gap: var(--s1);
  border-top: 1px solid var(--border);
}
.way-back code {
  overflow-x: auto;
  user-select: all;
}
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
