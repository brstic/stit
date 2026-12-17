<script setup lang="ts">
import { computed } from 'vue'
import { initials } from '@/lib/format'
import Icon from './Icon.vue'

// A subject as the API names it. Workload identities (SPIFFE IDs) are long:
// the last segment is shown and the whole identifier stays in the title.
const props = defineProps<{ subject: string | undefined | null; plain?: boolean }>()
const short = computed(() => {
  const s = props.subject ?? ''
  if (!s.startsWith('spiffe://')) return s
  return s.slice(s.lastIndexOf('/') + 1)
})
const machine = computed(() => (props.subject ?? '').startsWith('spiffe://'))
</script>

<template>
  <span v-if="subject" class="who" :title="machine ? subject : undefined">
    <span v-if="!plain" class="avatar" :class="{ machine }" aria-hidden="true"><Icon v-if="machine" name="cpu" /><template v-else>{{ initials(short) }}</template></span>
    <span class="who-name">{{ short }}</span>
  </span>
  <span v-else class="muted">—</span>
</template>

<style scoped>
.who {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  max-width: 100%;
  vertical-align: middle;
}
.who-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.avatar {
  width: 22px;
  height: 22px;
  font-size: 0.625rem;
}
.avatar.machine {
  background: var(--surface-3);
  color: var(--text-2);
}
.avatar.machine .icon {
  width: 13px;
  height: 13px;
}
</style>
