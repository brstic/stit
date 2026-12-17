<script setup lang="ts">
import { computed } from 'vue'
import { pathOf, type IconName } from './icons'

const props = defineProps<{ name: IconName; label?: string }>()
const d = computed(() => pathOf(props.name))
</script>

<template>
  <svg
    class="icon"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.75"
    stroke-linecap="round"
    stroke-linejoin="round"
    :role="label ? 'img' : undefined"
    :aria-label="label"
    :aria-hidden="label ? undefined : 'true'"
    focusable="false"
  >
    <path :d="d" />
  </svg>
</template>
