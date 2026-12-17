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
        <strong>{{ subject ? `${subject}: ` : '' }}opoziv (epoha {{ s.epoch }}) — {{ s.complete ? 'potvrdile su sve instance' : `potvrdilo ${s.confirmed.length} od ${total} instanci` }}</strong>
      </div>
      <span class="meter" :class="{ 'is-warn': !s.complete }" aria-hidden="true"><i :style="{ width: `${total ? (s.confirmed.length / total) * 100 : 0}%` }" /></span>
      <div v-if="s.pending.length" class="small">Još nisu potvrdile: {{ s.pending.join(', ') }}. Dok instanca ne potvrdi, kod nje važi ono što je imala do isteka paketa.</div>
    </div>
  </div>
  <div v-else-if="status.error.value" class="callout is-warn" role="status">
    <Icon name="alert" />
    <div>Opoziv je prihvaćen (epoha {{ epoch }}), ali stanje potvrda trenutno nije dostupno.</div>
  </div>
</template>
