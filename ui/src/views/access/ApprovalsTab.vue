<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import type { OperationApproval } from '@/api/types'
import { api, AUDIT_ROLES, session } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import Icon from '@/components/Icon.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import Who from '@/components/Who.vue'
import { useAction, useLoad } from '@/composables/useLoad'
import { fmtMinorAmount, fmtNumber } from '@/lib/format'
import { reasonLabel } from '@/lib/labels'

const canAudit = session.hasRole(...AUDIT_ROLES)
const recent = useLoad(() => api.audit({ action: 'operation.approve', limit: 10 }), { immediate: canAudit })

const form = reactive({ operation: '', workload: '', resourceType: '', resourceId: '', amount: null as number | null, intent: '', requester: '', params: '' })
const approving = useAction()
const result = ref<OperationApproval | null>(null)
const paramsError = computed(() => {
  if (!form.params.trim()) return ''
  try {
    JSON.parse(form.params)
    return ''
  } catch {
    return 'Parametri moraju biti ispravan JSON.'
  }
})
const valid = computed(
  () => !!form.operation.trim() && !!form.workload.trim() && !!form.resourceId.trim() && !!form.intent.trim() && !!form.requester.trim() && (form.amount ?? 0) > 0 && Number.isInteger(form.amount) && !paramsError.value,
)

async function approve() {
  if (!valid.value) return
  const r = await approving.run(() =>
    api.approveOperation(form.operation.trim(), {
      workload: form.workload.trim(),
      resource: { type: form.resourceType.trim(), id: form.resourceId.trim() },
      amount: form.amount ?? 0,
      intent: form.intent.trim(),
      requester: form.requester.trim(),
      params: form.params.trim() ? (JSON.parse(form.params) as unknown) : undefined,
    }),
  )
  if (r) {
    result.value = r
    if (canAudit) await recent.reload()
  }
}
function detailOf(e: { detail?: unknown }): Record<string, unknown> {
  return (e.detail ?? {}) as Record<string, unknown>
}
</script>

<template>
  <div class="grid cols-main">
    <div class="stack stack-lg">
      <section class="card">
        <header class="card-head">
          <div>
            <h2>Odobri operaciju</h2>
            <div class="sub">Druga osoba potvrđuje jednu tačno određenu radnju: ko, šta, nad čim i koliko.</div>
          </div>
        </header>
        <form class="card-body stack" @submit.prevent="approve">
          <div class="callout">
            <Icon name="info" />
            <div>Kontrolna ravan ne vodi listu zahteva koji čekaju odobrenje. Podatke unesite tačno kako stoje u zahtevu koji ste dobili: odobrenje važi samo za tu operaciju, taj resurs, taj iznos i tu nameru.</div>
          </div>
          <div class="form-grid">
            <label class="field">
              <span class="label">Operacija</span>
              <input v-model="form.operation" class="input" required placeholder="npr. order.refund" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Proces koji je izvršava</span>
              <input v-model="form.workload" class="input" required placeholder="npr. orders-api" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Vrsta resursa</span>
              <input v-model="form.resourceType" class="input" placeholder="npr. order" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Oznaka resursa</span>
              <input v-model="form.resourceId" class="input" required placeholder="npr. o-1001" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Iznos</span>
              <input v-model.number="form.amount" class="input" type="number" min="1" step="1" required />
              <span class="hint">U najmanjoj jedinici valute<template v-if="form.amount && form.amount > 0"> — {{ fmtMinorAmount(form.amount) }}</template>.</span>
            </label>
            <label class="field">
              <span class="label">Ko traži</span>
              <input v-model="form.requester" class="input" required placeholder="nalog podnosioca" spellcheck="false" autocomplete="off" />
              <span class="hint">Podnosilac ne može da odobri sopstveni zahtev.</span>
            </label>
            <label class="field full">
              <span class="label">Namera</span>
              <input v-model="form.intent" class="input" required placeholder="jedinstvena oznaka namere iz zahteva" spellcheck="false" autocomplete="off" />
              <span class="hint">Jedna namera se izvršava najviše jednom.</span>
            </label>
            <label class="field full">
              <span class="label">Parametri <span class="optional">(JSON, opciono)</span></span>
              <textarea v-model="form.params" class="textarea code" rows="3" spellcheck="false" :aria-invalid="!!paramsError" placeholder='{"reason": "…"}' />
              <span v-if="paramsError" class="field-error">{{ paramsError }}</span>
            </label>
          </div>
          <ErrorNote :error="approving.error.value" />
          <div class="row">
            <button type="submit" class="btn btn-primary" :disabled="!valid || approving.busy.value"><span v-if="approving.busy.value" class="spinner" /><Icon v-else name="check-circle" />Odobri operaciju</button>
            <span class="muted small">Zahteva svežu prijavu passkey-em i dokaz ključa uređaja.</span>
          </div>
        </form>
      </section>

      <section v-if="result" class="card">
        <header class="card-head">
          <h2>Odobrenje je izdato</h2>
          <StatusBadge tone="ok" icon="check">važi do <TimeText :at="result.claims.exp * 1000" mode="time" /></StatusBadge>
        </header>
        <div class="card-body stack">
          <dl class="kv">
            <dt>Operacija</dt>
            <dd>{{ result.claims.op }} · proces {{ result.claims.svc }}</dd>
            <dt>Resurs</dt>
            <dd class="mono">{{ result.claims.res }}</dd>
            <dt>Iznos</dt>
            <dd>{{ fmtNumber(result.claims.amt) }} ({{ fmtMinorAmount(result.claims.amt) }})</dd>
            <dt>Namera</dt>
            <dd class="mono">{{ result.claims.intent }}</dd>
            <dt>Podnosilac</dt>
            <dd>{{ result.claims.sub }}</dd>
            <dt>Odobrio</dt>
            <dd>{{ result.claims.apr }}</dd>
          </dl>
          <div class="stack stack-sm">
            <span class="label">Potpisano odobrenje</span>
            <pre class="code token" tabindex="0">{{ result.approval }}</pre>
            <span class="hint">Predaje se sistemu koji izvršava operaciju. Vezano je za navedene podatke i ne može se upotrebiti za drugu radnju.</span>
          </div>
        </div>
      </section>
    </div>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Nedavna odobrenja</h2>
          <div class="sub">Iz revizionog traga.</div>
        </div>
      </header>
      <div v-if="!canAudit" class="state compact">
        <span class="state-icon"><Icon name="lock" /></span>
        <p>Revizioni trag čitaju revizor, bezbednosni pregled i operater.</p>
      </div>
      <DataState v-else :loading="recent.loading.value" :error="recent.error.value" :empty="!recent.data.value?.events.length" compact icon="check-circle" empty-title="Nema zabeleženih odobrenja" @retry="recent.reload()">
        <ul class="recent">
          <li v-for="e in recent.data.value?.events" :key="e.seq">
            <div class="spread">
              <Who :subject="e.actor" />
              <StatusBadge :tone="e.outcome === 'ok' ? 'neutral' : 'danger'">{{ e.outcome === 'ok' ? 'Odobreno' : 'Odbijeno' }}</StatusBadge>
            </div>
            <div class="small">
              <span class="mono">{{ (e.resource ?? '').replace(/^operation\//, '') }}</span>
              <template v-if="detailOf(e).resource"> · {{ detailOf(e).resource }}</template>
              <template v-if="typeof detailOf(e).amount === 'number'"> · {{ fmtMinorAmount(detailOf(e).amount as number) }}</template>
            </div>
            <div class="muted small"><template v-if="e.outcome !== 'ok'">{{ reasonLabel(e.reason) }} · </template><TimeText :at="e.time" mode="datetime" /></div>
          </li>
        </ul>
      </DataState>
    </section>
  </div>
</template>

<style scoped>
.token {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  max-height: 140px;
}
.recent {
  display: flex;
  flex-direction: column;
}
.recent li {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: var(--s3) var(--s5);
}
.recent li + li {
  border-top: 1px solid var(--border);
}
</style>
