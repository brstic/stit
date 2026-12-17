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
    toast.ok('Dokaz je zabeležen', `${claimLabel(r.claim)} za ${r.subject}.`)
    await Promise.all([evidence.reload(), services.reload()])
  }
}
const sourceText = (s: string) => (s.startsWith('submitted:') ? `podneo ${s.slice(10)}` : s.startsWith('inventory:') ? `inventar ${s.slice(10)}` : s.startsWith('probe:') ? `proba ${s.slice(6)}` : s)
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Instance</h1>
        <p class="lead">Konektori, agenti, gateway-i i posrednici koji sprovode politiku: da li se javljaju, šta primenjuju i šta su našli na svojim hostovima.</p>
      </div>
      <div class="row row-tight">
        <StatusBadge v-for="[h, n] in byHealth" :key="h" :tone="healthTone(h)" :icon="h === 'healthy' ? 'check' : undefined">{{ n }} · {{ healthLabel(h).toLowerCase() }}</StatusBadge>
      </div>
    </header>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Instance</h2>
          <div class="sub">Tekuća epoha opoziva: {{ epoch }}</div>
        </div>
        <div v-if="kinds.length > 1" class="seg" role="group" aria-label="Vrsta instance">
          <button type="button" :aria-pressed="kind === ''" @click="kind = ''">Sve</button>
          <button v-for="k in kinds" :key="k" type="button" :aria-pressed="kind === k" @click="kind = k">{{ instanceKindLabel(k) }}</button>
        </div>
      </header>
      <DataState :loading="instances.loading.value" :error="instances.error.value" :empty="shown.length === 0" icon="server" empty-title="Nijedna instanca se nije javila" empty-text="Instanca se pojavljuje ovde kada se prvi put sinhronizuje sa kontrolnom ravni." @retry="instances.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Instanca</th>
                <th>Zdravlje</th>
                <th>Primenjuje</th>
                <th>Opozivi</th>
                <th>Poslednje javljanje</th>
                <th>Inventar</th>
                <th><span class="sr-only">Detalji</span></th>
              </tr>
            </thead>
            <tbody>
              <template v-for="i in shown" :key="i.name">
                <tr class="is-clickable" :class="{ 'is-selected': open === i.name }" @click="open = open === i.name ? null : i.name">
                  <td>
                    <div class="cell-main">{{ i.name }}</div>
                    <div class="cell-sub">{{ instanceKindLabel(i.kind) }}<template v-if="i.site"> · {{ i.site }}</template> · v{{ i.version }}</div>
                  </td>
                  <td><StatusBadge :tone="healthTone(i.health)" :icon="i.health === 'healthy' ? 'check' : undefined">{{ healthLabel(i.health) }}</StatusBadge></td>
                  <td>
                    <template v-if="i.active">revizija #{{ i.active.number }}</template>
                    <span v-else class="muted">nije potvrdila paket</span>
                    <div class="cell-sub">paket {{ i.revision }}</div>
                  </td>
                  <td>
                    <span :class="{ behind: i.revocationEpoch < epoch }">epoha {{ i.revocationEpoch }}</span>
                    <div v-if="i.revocationEpoch < epoch" class="cell-sub behind">kasni {{ epoch - i.revocationEpoch }}</div>
                  </td>
                  <td class="nowrap"><TimeText :at="i.lastSeen" /></td>
                  <td>
                    <span v-if="i.hasInventory">Prijavljen</span>
                    <span v-else class="muted">Nema</span>
                  </td>
                  <td class="actions">
                    <button type="button" class="btn btn-ghost btn-icon btn-sm" :aria-expanded="open === i.name" :aria-label="`Detalji instance ${i.name}`" @click.stop="open = open === i.name ? null : i.name">
                      <Icon :name="open === i.name ? 'chevron-down' : 'chevron-right'" />
                    </button>
                  </td>
                </tr>
                <tr v-if="open === i.name" class="expand">
                  <td colspan="7">
                    <dl class="kv">
                      <dt>Identitet</dt>
                      <dd class="mono">{{ i.identity }}</dd>
                      <dt>Prvo javljanje</dt>
                      <dd><TimeText :at="i.firstSeen" mode="datetime" /></dd>
                      <template v-if="i.issued">
                        <dt>Izdat paket</dt>
                        <dd>
                          {{ i.issued.revision }} · revizija politike #{{ i.issued.policy.number }} · obuhvat <code class="mono">{{ i.issued.target }}</code> · <HashText :value="i.issued.hash" />
                        </dd>
                        <dt>Paket važi do</dt>
                        <dd><TimeText :at="i.issued.notAfter" mode="datetime" /> <span class="muted">(izdat <TimeText :at="i.issued.at" />)</span></dd>
                      </template>
                      <template v-if="i.ack">
                        <dt>Potvrda paketa</dt>
                        <dd>{{ ackLabel(i.ack.status) }}<template v-if="i.ack.reason"> — {{ i.ack.reason }}</template> · <TimeText :at="i.ack.at * 1000" /></dd>
                      </template>
                      <dt>Događaji</dt>
                      <dd>potvrđeno do rednog broja {{ i.eventsAcked }}<template v-if="i.eventGaps"> · <strong class="behind">{{ i.eventGaps }} prekida u nizu</strong></template></dd>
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
            <h2>Nalazi</h2>
            <div class="sub">Putevi mimo zaštite koje su instance našle u inventaru.</div>
          </div>
        </header>
        <DataState :loading="findings.loading.value" :error="findings.error.value" :empty="!findings.data.value?.findings.length" compact empty-title="Nema otvorenih nalaza" empty-text="Prijavljeni inventari ne pokazuju put mimo zaštite." @retry="findings.reload()">
          <ul class="findings">
            <li v-for="f in findings.data.value?.findings" :key="f.id">
              <div class="spread">
                <span class="cell-main">{{ f.subject }}</span>
                <StatusBadge :tone="severityTone(f.severity)">{{ severityLabel(f.severity) }}</StatusBadge>
              </div>
              <div class="small">{{ findingKindLabel(f.kind) }} — {{ f.detail }}</div>
              <div class="muted small">viđeno <TimeText :at="f.seenAt" /></div>
            </li>
          </ul>
        </DataState>
      </section>

      <section class="card">
        <header class="card-head">
          <div>
            <h2>Dokazi</h2>
            <div class="sub">Na čemu počivaju nivoi pokrivenosti.</div>
          </div>
          <button v-if="claims.length" type="button" class="btn btn-sm" @click="openEvidence"><Icon name="plus" />Podnesi dokaz</button>
        </header>
        <DataState :loading="evidence.loading.value" :error="evidence.error.value" :empty="!evidence.data.value?.evidence.length" compact icon="doc" empty-title="Nema dokaza" empty-text="Dokaze prijavljuju agenti iz inventara i proba, a operater i revizor ih podnose ručno." @retry="evidence.reload()">
          <ul class="findings">
            <li v-for="e in evidence.data.value?.evidence" :key="e.id ?? e.subject + e.claim + e.source">
              <div class="spread">
                <span><span class="cell-main">{{ e.subject }}</span> <span class="muted">· {{ claimLabel(e.claim) }}</span></span>
                <StatusBadge v-if="e.passed && e.active" tone="ok" icon="check">Važi</StatusBadge>
                <StatusBadge v-else-if="e.passed" tone="warn">Prošao, nije aktivan</StatusBadge>
                <StatusBadge v-else tone="danger">Nije prošao</StatusBadge>
              </div>
              <div v-if="e.detail" class="small">{{ e.detail }}</div>
              <div class="muted small">
                {{ sourceText(e.source) }} · <TimeText :at="e.collectedAt" /> · važi do <TimeText :at="e.expiresAt" mode="datetime" /> · politika <HashText :value="e.policyHash" :length="8" />
              </div>
            </li>
          </ul>
        </DataState>
      </section>
    </div>

    <AppDialog :open="evidenceOpen" title="Podnesi dokaz" @close="evidenceOpen = false">
      <form @submit.prevent="submitEvidence">
        <div class="dialog-body">
          <p class="small">Dokaz se vezuje za aktivnu politiku i prestaje da važi kada se ona promeni ili kada istekne.</p>
          <div class="form-grid">
            <label class="field">
              <span class="label">Servis</span>
              <select v-model="form.subject" class="select" required>
                <option v-for="s in services.data.value?.services" :key="s.name" :value="s.name">{{ s.name }}</option>
              </select>
            </label>
            <label class="field">
              <span class="label">Šta dokazuje</span>
              <select v-model="form.claim" class="select" required>
                <option v-for="c in claims" :key="c" :value="c">{{ claimLabel(c) }}</option>
              </select>
            </label>
            <div class="field full">
              <span id="ev-result" class="label">Rezultat provere</span>
              <div class="seg" role="group" aria-labelledby="ev-result">
                <button type="button" :aria-pressed="form.passed" @click="form.passed = true">Prošla</button>
                <button type="button" :aria-pressed="!form.passed" @click="form.passed = false">Nije prošla</button>
              </div>
            </div>
            <label class="field full">
              <span class="label">Šta je provereno</span>
              <textarea v-model="form.detail" class="textarea" rows="2" required />
            </label>
            <label class="field">
              <span class="label">Referenca <span class="optional">(opciono)</span></span>
              <input v-model="form.reference" class="input" placeholder="broj zapisnika, tiket" />
            </label>
            <label class="field">
              <span class="label">Važi dana</span>
              <input v-model.number="form.validDays" class="input" type="number" min="1" max="90" required />
            </label>
          </div>
          <ErrorNote :error="submitting.error.value" />
        </div>
        <footer class="dialog-foot">
          <button type="button" class="btn" @click="evidenceOpen = false">Odustani</button>
          <button type="submit" class="btn btn-primary" :disabled="submitting.busy.value"><span v-if="submitting.busy.value" class="spinner" />Podnesi dokaz</button>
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
