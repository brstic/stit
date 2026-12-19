<script setup lang="ts">
import { computed } from 'vue'
import { api } from '@/auth/session'
import type { RevocationStatus } from '@/api/types'
import { useLoad, type Loaded } from '@/composables/useLoad'
import Icon from './Icon.vue'

// A revocation is not done when the control plane accepts it, but when the
// enforcement points confirm the epoch. This follows the confirmations.
const props = defineProps<{ epoch: number; subject?: string }>()
const status: Loaded<RevocationStatus> = useLoad(() => api.revocations(props.epoch), { watch: () => props.epoch, poll: (): number => (status.data.value?.complete ? 0 : 2000) })
const s = computed(() => status.data.value)
const total = computed(() => (s.value ? s.value.confirmed.length + s.value.pending.length : 0))
</script>

<template>
  <div v-if="s" class="callout" :class="s.complete ? 'is-ok' : 'is-warn'" role="status">
    <Icon :name="s.complete ? 'check-circle' : 'clock'" />
    <div class="grow stack stack-sm">
      <div>
        <strong>{{ subject ? `${subject}: ` : '' }}revocation (epoch {{ s.epoch }}) — {{ s.complete ? 'confirmed by all instances' : `confirmed by ${s.confirmed.length} of ${total} instances` }}</strong>
      </div>
      <span class="meter" :class="{ 'is-warn': !s.complete }" aria-hidden="true"><i :style="{ width: `${total ? (s.confirmed.length / total) * 100 : 0}%` }" /></span>
      <div v-if="s.pending.length" class="small">Not yet confirmed by: {{ s.pending.join(', ') }}. Until an instance confirms, what it had remains in effect there until its bundle expires.</div>
    </div>
  </div>
  <div v-else-if="status.error.value" class="callout is-warn" role="status">
    <Icon name="alert" />
    <div>The revocation was accepted (epoch {{ epoch }}), but the confirmation status is currently unavailable.</div>
  </div>
</template>
