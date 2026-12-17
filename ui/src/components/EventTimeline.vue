<script setup lang="ts">
import type { AuditEvent } from '@/api/types'
import { actionLabel, containLabel, reasonLabel } from '@/lib/labels'
import TimeText from './TimeText.vue'
import Who from './Who.vue'

// Audit events in the order they were recorded.
defineProps<{ events: AuditEvent[] }>()

function title(e: AuditEvent): string {
  const d = (e.detail ?? {}) as Record<string, unknown>
  if (e.action === 'incident.contain' && typeof d.action === 'string') return containLabel(d.action)
  return actionLabel(e.action)
}
function resourceOf(e: AuditEvent): string {
  const r = e.resource ?? ''
  const i = r.indexOf('/')
  return i > 0 ? r.slice(i + 1) : r
}
function known(code: string | undefined): boolean {
  return !!code && reasonLabel(code) !== code
}
</script>

<template>
  <ol class="timeline">
    <li v-for="e in events" :key="e.seq" :class="e.outcome === 'ok' ? 'is-ok' : 'is-deny'">
      <span class="t-time"><TimeText :at="e.time" mode="datetime" /></span>
      <span class="t-dot" aria-hidden="true" />
      <div class="stack stack-sm">
        <div class="t-title">
          {{ title(e) }}
          <span v-if="resourceOf(e)" class="t-res">{{ resourceOf(e) }}</span>
        </div>
        <div v-if="e.reason" class="t-body">{{ known(e.reason) ? reasonLabel(e.reason) : e.reason }}</div>
        <div class="t-meta"><Who :subject="e.actor" /> <span class="muted">· događaj #{{ e.seq }}</span></div>
      </div>
    </li>
  </ol>
</template>

<style scoped>
.t-res {
  font-family: var(--font-mono);
  font-size: 0.75rem;
  font-weight: 500;
  color: var(--text-2);
  margin-left: 6px;
  overflow-wrap: anywhere;
}
.t-meta {
  font-size: var(--text-xs);
  color: var(--text-2);
}
</style>
