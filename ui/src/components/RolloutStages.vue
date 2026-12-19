<script setup lang="ts">
import { computed } from 'vue'
import type { Release } from '@/api/types'

// The stages of a release as the control plane reports them: percentages of
// instances, the index of the current stage, and whether it stopped.
const props = defineProps<{ release: Release }>()

const stages = computed(() =>
  props.release.stages.map((pct, i) => {
    const r = props.release
    let state: 'done' | 'current' | 'halted' | 'todo' = 'todo'
    if (r.state === 'completed' || i < r.stage) state = 'done'
    else if (i === r.stage) state = r.state === 'halted' ? 'halted' : 'current'
    return { pct, state }
  }),
)
const label = (s: string) => (s === 'done' ? 'completed' : s === 'current' ? 'in progress' : s === 'halted' ? 'halted' : 'waiting')
</script>

<template>
  <ol class="stages" aria-label="Release stages">
    <li v-for="(s, i) in stages" :key="i" class="stage" :class="`is-${s.state}`" :aria-current="s.state === 'current' ? 'step' : undefined">
      <span class="stage-bar" />
      <span class="stage-label">{{ s.pct }}% <span class="stage-state">· {{ label(s.state) }}</span></span>
    </li>
  </ol>
</template>

<style scoped>
.stage-state {
  font-weight: 400;
  color: var(--text-3);
}
</style>
