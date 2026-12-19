<script setup lang="ts">
import { dismissToast, toasts } from '@/composables/ui'
import Icon from './Icon.vue'
</script>

<template>
  <div class="toasts" role="status" aria-live="polite">
    <div v-for="t in toasts" :key="t.id" class="toast" :class="`is-${t.tone}`">
      <Icon :name="t.tone === 'danger' ? 'alert' : t.tone === 'ok' ? 'check-circle' : 'info'" />
      <div class="grow">
        <div class="toast-title">{{ t.title }}</div>
        <div v-if="t.body" class="toast-body">{{ t.body }}</div>
      </div>
      <button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label="Dismiss notification" @click="dismissToast(t.id)"><Icon name="x" /></button>
    </div>
  </div>
</template>
