<script setup lang="ts">
import { computed } from 'vue'
import { now } from '@/composables/ui'
import { fmtDateTime, fmtDateTimeFull, fmtRelative, fmtTime, toDate } from '@/lib/format'

const props = withDefaults(defineProps<{ at: string | number | null | undefined; mode?: 'relative' | 'datetime' | 'time' }>(), { mode: 'relative' })
const date = computed(() => toDate(props.at))
const text = computed(() => {
  if (!date.value) return '—'
  if (props.mode === 'datetime') return fmtDateTime(date.value)
  if (props.mode === 'time') return fmtTime(date.value)
  return fmtRelative(date.value, now.value)
})
</script>

<template>
  <time v-if="date" :datetime="date.toISOString()" :title="fmtDateTimeFull(date)">{{ text }}</time>
  <span v-else>—</span>
</template>
