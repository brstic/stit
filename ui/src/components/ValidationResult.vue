<script setup lang="ts">
import { computed } from 'vue'
import type { ValidationResult } from '@/api/types'
import { summaryKeyLabel } from '@/lib/labels'
import HashText from './HashText.vue'
import IssueList from './IssueList.vue'
import StatusBadge from './StatusBadge.vue'

const props = defineProps<{ result: ValidationResult }>()
const errors = computed(() => props.result.issues.filter((i) => i.severity === 'error').length)
const others = computed(() => props.result.issues.length - errors.value)
const summary = computed(() => Object.entries(props.result.summary ?? {}).filter(([, n]) => n > 0))
</script>

<template>
  <div class="stack">
    <div class="row">
      <StatusBadge v-if="result.valid" tone="ok" icon="check">Politika je ispravna</StatusBadge>
      <StatusBadge v-else tone="danger" icon="alert">Politika ima greške ({{ errors }})</StatusBadge>
      <StatusBadge v-if="others" tone="warn">{{ others }} upozorenja i napomena</StatusBadge>
      <span v-if="result.hash" class="muted small">hash <HashText :value="result.hash" /></span>
    </div>
    <div v-if="summary.length" class="row row-tight">
      <span v-for="[k, n] in summary" :key="k" class="chip">{{ summaryKeyLabel(k) }} <strong>{{ n }}</strong></span>
    </div>
    <IssueList v-if="result.issues.length" :issues="result.issues" />
    <p v-else class="muted small">Provera nije našla nijednu primedbu.</p>
  </div>
</template>
