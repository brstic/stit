<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { api, ROLE, session } from '@/auth/session'
import AppDialog from '@/components/AppDialog.vue'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import HashText from '@/components/HashText.vue'
import Icon from '@/components/Icon.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { ackLabel, claimLabel, findingKindLabel, healthLabel, healthTone, instanceKindLabel, severityLabel, severityTone } from '@/lib/labels'

const instances = useLoad(() => api.instances(), { poll: 10_000 })
const findings = useLoad(() => api.findings(), { poll: 30_000 })
const evidence = useLoad(() => api.evidence(), { poll: 60_000 })
const services = useLoad(() => api.services())

const list = computed(() => instances.data.value?.instances ?? [])
const epoch = computed(() => instances.data.value?.revocationEpoch ?? 0)
const open = ref<string | null>(null)
const kind = ref('')
const kinds = computed(() => [...new Set(list.value.map((i) => i.kind))].sort())
const shown = computed(() => list.value.filter((i) => !kind.value || i.kind === kind.value))
const byHealth = computed(() => {
  const m = new Map<string, number>()
  for (const i of list.value) m.set(i.health, (m.get(i.health) ?? 0) + 1)
  return [...m.entries()].sort((a, b) => (a[0] === 'healthy' ? -1 : b[0] === 'healthy' ? 1 : a[0].localeCompare(b[0])))
})

// ---- submitting evidence ------------------------------------------------------
const claims = computed(() => {
  const c: string[] = []
  if (session.hasRole(ROLE.operator)) c.push('path-closed:ipv4', 'path-closed:ipv6', 'path-closed:segment', 'recovery-test')
  if (session.hasRole(ROLE.reviewer)) c.push('independent-review')
  return c
})
const evidenceOpen = ref(false)
const form = reactive({ subject: '', claim: '', passed: true, reference: '', detail: '', validDays: 30 })
const submitting = useAction()
function openEvidence() {
  Object.assign(form, { subject: services.data.value?.services[0]?.name ?? '', claim: claims.value[0] ?? '', passed: true, reference: '', detail: '', validDays: 30 })
  submitting.reset()
  evidenceOpen.value = true
}
async function submitEvidence() {
  const r = await submitting.run(() => api.submitEvidence({ ...form, reference: form.reference.trim(), detail: form.detail.trim() }))
  if (r) {
    evidenceOpen.value = false
    toast.ok('Evidence recorded', `${claimLabel(r.claim)} for ${r.subject}.`)
    await Promise.all([evidence.reload(), services.reload()])
  }
}
const sourceText = (s: string) => (s.startsWith('submitted:') ? `submitted by ${s.slice(10)}` : s.startsWith('inventory:') ? `inventory ${s.slice(10)}` : s.startsWith('probe:') ? `probe ${s.slice(6)}` : s)
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Instances</h1>
        <p class="lead">Connectors, agents, gateways and brokers that enforce the policy: whether they report in, what they apply and what they have found on their hosts.</p>
      </div>
      <div class="row row-tight">
        <StatusBadge v-for="[h, n] in byHealth" :key="h" :tone="healthTone(h)" :icon="h === 'healthy' ? 'check' : undefined">{{ n }} · {{ healthLabel(h).toLowerCase() }}</StatusBadge>
      </div>
    </header>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Instances</h2>
          <div class="sub">Current revocation epoch: {{ epoch }}</div>
        </div>
        <div v-if="kinds.length > 1" class="seg" role="group" aria-label="Instance kind">
          <button type="button" :aria-pressed="kind === ''" @click="kind = ''">All</button>
          <button v-for="k in kinds" :key="k" type="button" :aria-pressed="kind === k" @click="kind = k">{{ instanceKindLabel(k) }}</button>
        </div>
      </header>
      <DataState :loading="instances.loading.value" :error="instances.error.value" :empty="shown.length === 0" icon="server" empty-title="No instance has reported in" empty-text="An instance appears here when it first syncs with the control plane." @retry="instances.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Instance</th>
                <th>Health</th>
                <th>Applies</th>
                <th>Revocations</th>
                <th>Last seen</th>
                <th>Inventory</th>
                <th><span class="sr-only">Details</span></th>
              </tr>
            </thead>
            <tbody>
              <template v-for="i in shown" :key="i.name">
                <tr class="is-clickable" :class="{ 'is-selected': open === i.name }" @click="open = open === i.name ? null : i.name">
                  <td>
                    <div class="cell-main">{{ i.name }}</div>
                    <div class="cell-sub">{{ instanceKindLabel(i.kind) }}<template v-if="i.site"> · {{ i.site }}</template> · v{{ i.version }}</div>
                  </td>
                  <td><StatusBadge :tone="healthTone(i.health)" :icon="i.health === 'healthy' ? 'check' : undefined">{{ healthLabel(i.health) }}</StatusBadge><div v-if="i.health === 'clock-skew'" class="cell-sub">{{ Math.abs(i.clockSkewSeconds ?? 0) }} s {{ (i.clockSkewSeconds ?? 0) > 0 ? 'ahead' : 'behind' }}</div></td>
                  <td>
                    <template v-if="i.active">revision #{{ i.active.number }}</template>
                    <span v-else class="muted">has not confirmed a bundle</span>
                    <div class="cell-sub">bundle {{ i.revision }}</div>
                  </td>
                  <td>
                    <span :class="{ behind: i.revocationEpoch < epoch }">epoch {{ i.revocationEpoch }}</span>
                    <div v-if="i.revocationEpoch < epoch" class="cell-sub behind">{{ epoch - i.revocationEpoch }} behind</div>
                  </td>
                  <td class="nowrap"><TimeText :at="i.lastSeen" /></td>
                  <td>
                    <span v-if="i.hasInventory">Reported</span>
                    <span v-else class="muted">None</span>
                  </td>
                  <td class="actions">
                    <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-expanded="open === i.name" :aria-label="`Details of instance ${i.name}`" @click.stop="open = open === i.name ? null : i.name">
                      <Icon :name="open === i.name ? 'chevron-down' : 'chevron-right'" />
                    </button>
                  </td>
                </tr>
                <tr v-if="open === i.name" class="expand">
                  <td colspan="7">
                    <dl class="kv">
                      <dt>Identity</dt>
                      <dd class="mono">{{ i.identity }}</dd>
                      <dt>First seen</dt>
                      <dd><TimeText :at="i.firstSeen" mode="datetime" /></dd>
                      <template v-if="i.issued">
                        <dt>Issued bundle</dt>
                        <dd>
                          {{ i.issued.revision }} · policy revision #{{ i.issued.policy.number }} · target <code class="mono">{{ i.issued.target }}</code> · <HashText :value="i.issued.hash" />
                        </dd>
                        <dt>Bundle valid until</dt>
                        <dd><TimeText :at="i.issued.notAfter" mode="datetime" /> <span class="muted">(issued <TimeText :at="i.issued.at" />)</span></dd>
                      </template>
                      <template v-if="i.ack">
                        <dt>Bundle acknowledgement</dt>
                        <dd>{{ ackLabel(i.ack.status) }}<template v-if="i.ack.reason"> — {{ i.ack.reason }}</template> · <TimeText :at="i.ack.at * 1000" /></dd>
                      </template>
                      <dt>Events</dt>
                      <dd>acknowledged up to sequence number {{ i.eventsAcked }}<template v-if="i.eventGaps"> · <strong class="behind">{{ i.eventGaps }} gaps in the sequence</strong></template></dd>
                      <template v-if="i.decisions"><dt>Decisions</dt><dd>{{ i.decisions }} under this policy, p99 {{ (i.decisionP99Ms ?? 0).toFixed(1) }} ms</dd></template>
                    </dl>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </DataState>
    </section>

    <div class="grid cols-2 lower">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Findings</h2>
            <div class="sub">Paths around the protection that instances found in their inventory.</div>
          </div>
        </header>
        <DataState :loading="findings.loading.value" :error="findings.error.value" :empty="!findings.data.value?.findings.length" compact empty-title="No open findings" empty-text="The reported inventories show no path around the protection." @retry="findings.reload()">
          <ul class="findings">
            <li v-for="f in findings.data.value?.findings" :key="f.id">
              <div class="spread">
                <span class="cell-main">{{ f.subject }}</span>
                <StatusBadge :tone="severityTone(f.severity)">{{ severityLabel(f.severity) }}</StatusBadge>
              </div>
              <div class="small">{{ findingKindLabel(f.kind) }} — {{ f.detail }}</div>
              <div class="muted small">seen <TimeText :at="f.seenAt" /></div>
            </li>
          </ul>
        </DataState>
      </section>

      <section class="card">
        <header class="card-head">
          <div>
            <h2>Evidence</h2>
            <div class="sub">What the coverage levels rest on.</div>
          </div>
          <button v-if="claims.length" type="button" class="btn btn-sm" @click="openEvidence"><Icon name="plus" />Submit evidence</button>
        </header>
        <DataState :loading="evidence.loading.value" :error="evidence.error.value" :empty="!evidence.data.value?.evidence.length" compact icon="doc" empty-title="No evidence" empty-text="Agents report evidence from inventories and probes; the operator and auditor submit it manually." @retry="evidence.reload()">
          <ul class="findings">
            <li v-for="e in evidence.data.value?.evidence" :key="e.id ?? e.subject + e.claim + e.source">
              <div class="spread">
                <span><span class="cell-main">{{ e.subject }}</span> <span class="muted">· {{ claimLabel(e.claim) }}</span></span>
                <StatusBadge v-if="e.passed && e.active" tone="ok" icon="check">Valid</StatusBadge>
                <StatusBadge v-else-if="e.passed" tone="warn">Passed, not active</StatusBadge>
                <StatusBadge v-else tone="danger">Failed</StatusBadge>
              </div>
              <div v-if="e.detail" class="small">{{ e.detail }}</div>
              <div class="muted small">
                {{ sourceText(e.source) }} · <TimeText :at="e.collectedAt" /> · valid until <TimeText :at="e.expiresAt" mode="datetime" /> · policy <HashText :value="e.policyHash" :length="8" />
              </div>
            </li>
          </ul>
        </DataState>
      </section>
    </div>

    <AppDialog :open="evidenceOpen" title="Submit evidence" @close="evidenceOpen = false">
      <form @submit.prevent="submitEvidence">
        <div class="dialog-body">
          <p class="small">Evidence is bound to the active policy and stops being valid when the policy changes or when the evidence expires.</p>
          <div class="form-grid">
            <label class="field">
              <span class="label">Service</span>
              <select v-model="form.subject" class="select" required>
                <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
            </label>
            <label class="field">
              <span class="label">What it proves</span>
              <select v-model="form.claim" class="select" required>
                <option v-for="c in claims" :key="c" :value="c">{{ claimLabel(c) }}</option>
              </select>
            </label>
            <div class="field full">
              <span id="ev-result" class="label">Check result</span>
              <div class="seg" role="group" aria-labelledby="ev-result">
                <button type="button" :aria-pressed="form.passed" @click="form.passed = true">Passed</button>
                <button type="button" :aria-pressed="!form.passed" @click="form.passed = false">Failed</button>
              </div>
            </div>
            <label class="field full">
              <span class="label">What was checked</span>
              <textarea v-model="form.detail" class="textarea" rows="2" required />
            </label>
            <label class="field">
              <span class="label">Reference <span class="optional">(optional)</span></span>
              <input v-model="form.reference" class="input" placeholder="report number, ticket" />
            </label>
            <label class="field">
              <span class="label">Valid for days</span>
              <input v-model.number="form.validDays" class="input" type="number" min="1" max="90" required />
            </label>
          </div>
          <ErrorNote :error="submitting.error.value" />
        </div>
        <footer class="dialog-foot">
          <button type="button" class="btn" @click="evidenceOpen = false">Cancel</button>
          <button type="submit" class="btn btn-primary" :disabled="submitting.busy.value"><span v-if="submitting.busy.value" class="spinner" />Submit evidence</button>
        </footer>
      </form>
    </AppDialog>
  </div>
</template>

<style scoped>
.behind {
  color: var(--danger);
  font-weight: 600;
}
.findings {
  display: flex;
  flex-direction: column;
}
.findings li {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: var(--s3) var(--s5);
}
.findings li + li {
  border-top: 1px solid var(--border);
}
.expand .kv {
  max-width: 900px;
}
.lower {
  align-items: start;
}
</style>
