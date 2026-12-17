<script setup lang="ts">
import { computed } from 'vue'
import type { ApiError } from '@/api/client'
import { errorText } from '@/lib/labels'
import Icon from './Icon.vue'
import type { IconName } from './icons'

// The three states every panel has before it has something to show.
const props = withDefaults(
  defineProps<{
    loading?: boolean
    error?: ApiError | null
    empty?: boolean
    emptyTitle?: string
    emptyText?: string
    icon?: IconName
    compact?: boolean
    /** Rows of the placeholder shown while loading. */
    rows?: number
  }>(),
  { rows: 3, icon: 'check' },
)
defineEmits<{ retry: [] }>()

const forbidden = computed(() => props.error?.status === 403 && props.error.code === 'forbidden')
</script>

<template>
  <div v-if="loading" class="skeletons" :class="{ compact }" role="status" aria-label="Učitavanje">
    <span v-for="i in rows" :key="i" class="skeleton" :style="{ width: `${92 - ((i * 17) % 40)}%` }" />
  </div>
  <div v-else-if="error && forbidden" class="state" :class="{ compact }">
    <span class="state-icon"><Icon name="lock" /></span>
    <h3>Nije dostupno vašoj ulozi</h3>
    <p>Kontrolna ravan je odbila ovaj uvid za nalog kojim ste prijavljeni.</p>
    <span class="state-meta"><code>{{ error.code }}</code><template v-if="error.requestId"> · zahtev {{ error.requestId }}</template></span>
  </div>
  <div v-else-if="error" class="state is-error" :class="{ compact }" role="alert">
    <span class="state-icon"><Icon name="alert" /></span>
    <h3>Podaci nisu učitani</h3>
    <p>{{ errorText(error.code, error.message) }}</p>
    <span class="state-meta"><code>{{ error.code }}</code><template v-if="error.requestId"> · zahtev {{ error.requestId }}</template></span>
    <button type="button" class="btn btn-sm" @click="$emit('retry')"><Icon name="refresh" />Pokušaj ponovo</button>
  </div>
  <div v-else-if="empty" class="state" :class="{ compact }">
    <span class="state-icon"><Icon :name="icon" /></span>
    <h3 v-if="emptyTitle">{{ emptyTitle }}</h3>
    <p v-if="emptyText">{{ emptyText }}</p>
    <slot name="empty-action" />
  </div>
  <slot v-else />
</template>

<style scoped>
.skeletons {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: var(--s6) var(--s5);
}
.skeletons.compact {
  padding: var(--s4) var(--s5);
}
.state .btn {
  margin-top: var(--s2);
}
</style>
