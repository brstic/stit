<script setup lang="ts">
import type { Tone } from '@/lib/labels'
import Icon from './Icon.vue'
import type { IconName } from './icons'

defineProps<{ tone: Tone; icon?: IconName }>()
</script>

<template>
  <span class="badge" :class="tone === 'neutral' ? '' : `is-${tone}`">
    <Icon v-if="icon" :name="icon" />
    <Icon v-else-if="tone === 'unknown'" name="help" />
    <slot />
  </span>
</template>
