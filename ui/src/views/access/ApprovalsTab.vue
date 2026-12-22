<script setup lang="ts">
import { computed, onScopeDispose, reactive, ref } from 'vue'
import type { ApprovalRequest, OperationApproval } from '@/api/types'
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
    return 'Parameters must be valid JSON.'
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
  if (!r) return
  if ('request' in r) return follow(r)
  result.value = r
  if (canAudit) await recent.reload()
}

// Where the approval page is configured, the key signs there and this view
// only learns of the outcome.
const waiting = ref<ApprovalRequest | null>(null)
let timer: ReturnType<typeof setTimeout> | undefined
onScopeDispose(() => clearTimeout(timer))
function follow(r: ApprovalRequest) {
  clearTimeout(timer)
  result.value = null
  waiting.value = r
  const look = async () => {
    try {
      const now = await api.operationApproval(r.request)
      if (waiting.value?.request !== r.request) return
      waiting.value = { ...now, url: r.url }
      if (now.state === 'approved' && now.approval && now.claims) {
        result.value = { approval: now.approval, claims: now.claims }
        waiting.value = null
      }
      if (now.state !== 'pending') {
        if (canAudit) await recent.reload()
        return
      }
    } catch {
      // The next look may get through; the request ends by itself.
    }
    timer = setTimeout(look, 2000)
  }
  timer = setTimeout(look, 2000)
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
            <h2>Approve an operation</h2>
            <div class="sub">A second person confirms one precisely defined action: who, what, on what and how much.</div>
          </div>
        </header>
        <form class="card-body stack" @submit.prevent="approve">
          <div class="callout">
            <Icon name="info" />
            <div>The control plane keeps no list of requests awaiting approval. Enter the details exactly as they appear in the request you received: the approval is valid only for that operation, that resource, that amount and that intent.</div>
          </div>
          <div class="form-grid">
            <label class="field">
              <span class="label">Operation</span>
              <input v-model="form.operation" class="input" required placeholder="e.g. order.refund" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Workload that performs it</span>
              <input v-model="form.workload" class="input" required placeholder="e.g. orders-api" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Resource type</span>
              <input v-model="form.resourceType" class="input" placeholder="e.g. order" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Resource ID</span>
              <input v-model="form.resourceId" class="input" required placeholder="e.g. o-1001" spellcheck="false" autocomplete="off" />
            </label>
            <label class="field">
              <span class="label">Amount</span>
              <input v-model.number="form.amount" class="input" type="number" min="1" step="1" required />
              <span class="hint">In the smallest currency unit<template v-if="form.amount && form.amount > 0"> — {{ fmtMinorAmount(form.amount) }}</template>.</span>
            </label>
            <label class="field">
              <span class="label">Requested by</span>
              <input v-model="form.requester" class="input" required placeholder="requester's account" spellcheck="false" autocomplete="off" />
              <span class="hint">The requester cannot approve their own request.</span>
            </label>
            <label class="field full">
              <span class="label">Intent</span>
              <input v-model="form.intent" class="input" required placeholder="unique intent ID from the request" spellcheck="false" autocomplete="off" />
              <span class="hint">An intent is executed at most once.</span>
            </label>
            <label class="field full">
              <span class="label">Parameters <span class="optional">(JSON, optional)</span></span>
              <textarea v-model="form.params" class="textarea code" rows="3" spellcheck="false" :aria-invalid="!!paramsError" placeholder='{"reason": "…"}' />
              <span v-if="paramsError" class="field-error">{{ paramsError }}</span>
            </label>
          </div>
          <ErrorNote :error="approving.error.value" />
          <div class="row">
            <button type="submit" class="btn btn-primary" :disabled="!valid || approving.busy.value"><span v-if="approving.busy.value" class="spinner" /><Icon v-else name="check-circle" />Approve operation</button>
            <span class="muted small">Requires your passkey and a device key proof.</span>
          </div>
        </form>
      </section>

      <section v-if="waiting" class="card" data-test="waiting">
        <header class="card-head">
          <h2>{{ waiting.state === 'pending' ? 'Waiting for your key' : 'Not approved' }}</h2>
          <StatusBadge :tone="waiting.state === 'pending' ? 'info' : 'danger'">{{ waiting.state }}</StatusBadge>
        </header>
        <div v-if="waiting.state === 'pending'" class="card-body stack">
          <p>Operations are approved on a page of their own, which this console cannot change. Compare what stands there with the request you received, then sign it with your key.</p>
          <div><a :href="waiting.url" target="_blank" rel="noopener noreferrer" class="btn btn-primary">Open the approval page</a></div>
          <span class="hint">{{ waiting.url }} · until <TimeText :at="waiting.expiresAt" mode="time" /></span>
        </div>
      </section>

      <section v-if="result" class="card">
        <header class="card-head">
          <h2>Approval issued</h2>
          <StatusBadge tone="ok" icon="check">valid until <TimeText :at="result.claims.exp * 1000" mode="time" /></StatusBadge>
        </header>
        <div class="card-body stack">
          <dl class="kv">
            <dt>Operation</dt>
            <dd>{{ result.claims.op }} · workload {{ result.claims.svc }}</dd>
            <dt>Resource</dt>
            <dd class="mono">{{ result.claims.res }}</dd>
            <dt>Amount</dt>
            <dd>{{ fmtNumber(result.claims.amt) }} ({{ fmtMinorAmount(result.claims.amt) }})</dd>
            <dt>Intent</dt>
            <dd class="mono">{{ result.claims.intent }}</dd>
            <dt>Requester</dt>
            <dd>{{ result.claims.sub }}</dd>
            <dt>Approved by</dt>
            <dd>{{ result.claims.apr }}</dd>
          </dl>
          <div class="stack stack-sm">
            <span class="label">Signed approval</span>
            <pre class="code token" tabindex="0">{{ result.approval }}</pre>
            <span class="hint">Hand it to the system that performs the operation. It is bound to the details above and cannot be used for any other action.</span>
          </div>
        </div>
      </section>
    </div>

    <section class="card">
      <header class="card-head">
        <div>
          <h2>Recent approvals</h2>
          <div class="sub">From the audit trail.</div>
        </div>
      </header>
      <div v-if="!canAudit" class="state compact">
        <span class="state-icon"><Icon name="lock" /></span>
        <p>The audit trail is readable by the auditor, security reviewer and operator roles.</p>
      </div>
      <DataState v-else :loading="recent.loading.value" :error="recent.error.value" :empty="!recent.data.value?.events.length" compact icon="check-circle" empty-title="No approvals recorded" @retry="recent.reload()">
        <ul class="recent">
          <li v-for="e in recent.data.value?.events" :key="e.seq">
            <div class="spread">
              <Who :subject="e.actor" />
              <StatusBadge :tone="e.outcome === 'ok' ? 'neutral' : 'danger'">{{ e.outcome === 'ok' ? 'Approved' : 'Denied' }}</StatusBadge>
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
