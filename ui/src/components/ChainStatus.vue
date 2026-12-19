<script setup lang="ts">
import { api, ROLE, session } from '@/auth/session'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { fmtNumber } from '@/lib/format'
import DataState from './DataState.vue'
import ErrorNote from './ErrorNote.vue'
import Icon from './Icon.vue'
import StatusBadge from './StatusBadge.vue'

// Whether the audit trail is whole: the control plane recomputes the hash
// chain and compares it with the checkpoints kept outside its own database.
const verification = useLoad(() => api.verifyAudit())
const checkpoint = useAction()
const canCheckpoint = () => session.hasRole(ROLE.operator, ROLE.auditor)

async function makeCheckpoint() {
  const r = await checkpoint.run(() => api.checkpointAudit())
  if (r) {
    toast.ok('Checkpoint recorded', `Up to event #${r.checkpoint.seq}.`)
    await verification.reload()
  }
}
// `wide` lays the card out as one strip above a full-width table.
defineProps<{ wide?: boolean }>()
defineExpose({ reload: verification.reload })
</script>

<template>
  <section class="card chain" :class="{ 'is-wide': wide }">
    <header class="card-head">
      <h2>Trail integrity</h2>
      <button type="button" class="btn btn-ghost btn-sm" :disabled="verification.refreshing.value" @click="verification.reload()">
        <span v-if="verification.refreshing.value" class="spinner" /><Icon v-else name="refresh" />Verify
      </button>
    </header>
    <DataState :loading="verification.loading.value" :error="verification.error.value" compact @retry="verification.reload()">
      <div v-if="verification.data.value" class="card-body stack facts">
        <div class="row">
          <StatusBadge v-if="verification.data.value.result.ok" tone="ok" icon="check">Chain is intact</StatusBadge>
          <StatusBadge v-else tone="danger" icon="alert">Chain is broken</StatusBadge>
          <StatusBadge v-if="verification.data.value.anchored" tone="ok" icon="lock">Anchored outside the database</StatusBadge>
          <StatusBadge v-else tone="unknown">Not anchored outside the database</StatusBadge>
        </div>
        <div v-if="!verification.data.value.result.ok" class="callout is-danger" role="alert">
          <Icon name="alert" />
          <div><strong>Verification failed.</strong> {{ verification.data.value.result.problem }}</div>
        </div>
        <dl class="kv">
          <dt>Events verified</dt>
          <dd>{{ fmtNumber(verification.data.value.result.events) }}</dd>
          <dt>Last event</dt>
          <dd>#{{ verification.data.value.result.lastSeq }}</dd>
          <dt>Checkpoints</dt>
          <dd>{{ fmtNumber(verification.data.value.result.checkpoints) }}</dd>
        </dl>
        <ErrorNote :error="checkpoint.error.value" />
        <div v-if="canCheckpoint()">
          <button type="button" class="btn btn-sm" :disabled="checkpoint.busy.value" @click="makeCheckpoint">
            <span v-if="checkpoint.busy.value" class="spinner" />Record checkpoint
          </button>
        </div>
      </div>
    </DataState>
  </section>
</template>

<style scoped>
.chain .card-head h2 {
  white-space: nowrap;
}
.is-wide .facts {
  flex-direction: row;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--s3) var(--s6);
}
.is-wide .kv {
  display: flex;
  flex-wrap: wrap;
  gap: var(--s1) var(--s2);
  align-items: baseline;
}
.is-wide .kv dd {
  margin-right: var(--s4);
  font-variant-numeric: tabular-nums;
  font-weight: 500;
}
.is-wide .facts > :last-child:not(.kv) {
  margin-left: auto;
}
</style>
