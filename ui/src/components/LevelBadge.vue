<script setup lang="ts">
// Coverage level 0–4 as the API reports it. The bars are a meter, not a
// verdict: no level is drawn in green.
defineProps<{ level: number; name?: string; compact?: boolean }>()
</script>

<template>
  <span class="level" :data-level="level" :title="name ? `Level ${level} — ${name}` : `Level ${level}`">
    <span class="level-bars" aria-hidden="true"><i /><i /><i /><i /></span>
    <span class="level-num">L{{ level }}</span>
    <span v-if="name && !compact" class="level-name">{{ name }}</span>
    <span v-else-if="name" class="sr-only">{{ name }}</span>
  </span>
</template>
