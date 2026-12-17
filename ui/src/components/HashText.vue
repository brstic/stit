<script setup lang="ts">
import { shortHash } from '@/lib/format'

defineProps<{ value: string | undefined | null; length?: number }>()
</script>

<template>
  <code v-if="value" class="hash" :title="value">{{ shortHash(value, length ?? 10) }}</code>
  <span v-else class="muted">—</span>
</template>
