<script setup lang="ts">
import type { PolicyIssue } from '@/api/types'
import { issueSeverityLabel } from '@/lib/labels'
import StatusBadge from './StatusBadge.vue'

defineProps<{ issues: PolicyIssue[] }>()
const tone = (s: string) => (s === 'error' ? 'danger' : s === 'warning' ? 'warn' : 'neutral')
</script>

<template>
  <ul class="issues">
    <li v-for="(i, n) in issues" :key="n">
      <StatusBadge :tone="tone(i.severity)">{{ issueSeverityLabel(i.severity) }}</StatusBadge>
      <div class="grow">
        <div class="msg">{{ i.message }}</div>
        <div class="ref"><code>{{ i.code }}</code><template v-if="i.ref"> · {{ i.ref }}</template></div>
      </div>
    </li>
  </ul>
</template>

<style scoped>
.issues {
  display: flex;
  flex-direction: column;
}
li {
  display: flex;
  gap: var(--s3);
  align-items: flex-start;
  padding: var(--s3) 0;
  font-size: var(--text-sm);
}
li + li {
  border-top: 1px solid var(--border);
}
.msg {
  overflow-wrap: anywhere;
}
.ref {
  color: var(--text-3);
  font-size: var(--text-xs);
  margin-top: 2px;
}
.ref code {
  font-family: var(--font-mono);
}
</style>
