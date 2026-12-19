<script setup lang="ts">
import type { Coverage } from '@/api/types'
import { fmtGoDuration } from '@/lib/format'
import { checkStatusLabel, checkStatusTone } from '@/lib/labels'
import StatusBadge from './StatusBadge.vue'

// The checks behind a coverage level: each is confirmed, missing, stale or
// unknown, and the level is the highest one with nothing open below it.
defineProps<{ coverage: Coverage }>()
</script>

<template>
  <ul class="checks">
    <li v-for="(c, i) in coverage.checks" :key="i" :class="`is-${c.status}`">
      <span class="lvl" :title="`Requirement for level ${c.level}`">L{{ c.level }}</span>
      <div class="grow">
        <div class="name">{{ c.name }}</div>
        <div v-if="c.detail" class="detail">{{ c.detail }}</div>
      </div>
      <StatusBadge :tone="checkStatusTone(c.status)" :icon="c.status === 'ok' ? 'check' : undefined">{{ checkStatusLabel(c.status) }}</StatusBadge>
    </li>
  </ul>
  <p v-if="coverage.evidenceAge" class="age muted">The oldest evidence this level relies on is {{ fmtGoDuration(coverage.evidenceAge) }} old.</p>
</template>

<style scoped>
.checks {
  display: flex;
  flex-direction: column;
}
li {
  display: flex;
  align-items: flex-start;
  gap: var(--s3);
  padding: 10px var(--s5);
  font-size: var(--text-sm);
}
li + li {
  border-top: 1px solid var(--border);
}
.lvl {
  flex: none;
  width: 26px;
  font-size: var(--text-xs);
  font-weight: 650;
  color: var(--text-3);
  padding-top: 2px;
  font-variant-numeric: tabular-nums;
}
.name {
  font-weight: 550;
}
.detail {
  color: var(--text-3);
  font-size: var(--text-xs);
  margin-top: 1px;
  overflow-wrap: anywhere;
}
.age {
  padding: var(--s3) var(--s5);
  border-top: 1px solid var(--border);
  font-size: var(--text-xs);
}
</style>
