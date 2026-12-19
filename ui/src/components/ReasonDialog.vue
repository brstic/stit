<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { ApiError } from '@/api/client'
import type { Incident } from '@/api/types'
import AppDialog from './AppDialog.vue'
import ErrorNote from './ErrorNote.vue'

// Every change that ends access asks for a reason, and may be tied to an
// incident so that it appears on the incident's timeline.
const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    confirmLabel: string
    danger?: boolean
    busy?: boolean
    error?: ApiError | null
    reasonLabel?: string
    minLength?: number
    placeholder?: string
    /** Open incidents to choose from; omit to hide the field. */
    incidents?: Incident[]
    incident?: string
  }>(),
  { reasonLabel: 'Reason', minLength: 1 },
)
const emit = defineEmits<{ close: []; submit: [payload: { reason: string; incident: string }] }>()

const reason = ref('')
const incident = ref('')
watch(
  () => props.open,
  (open) => {
    if (open) {
      reason.value = ''
      incident.value = props.incident ?? ''
    }
  },
)
const valid = computed(() => reason.value.trim().length >= props.minLength)

function submit() {
  if (!valid.value || props.busy) return
  emit('submit', { reason: reason.value.trim(), incident: incident.value })
}
</script>

<template>
  <AppDialog :open="open" :title="title" @close="emit('close')">
    <template #lead><slot name="lead" /></template>
    <form class="dialog-form" @submit.prevent="submit">
      <div class="dialog-body">
        <slot />
        <label class="field">
          <span class="label">{{ reasonLabel }}</span>
          <textarea v-model="reason" class="textarea" rows="3" required :placeholder="placeholder" autofocus />
          <span v-if="minLength > 1" class="hint">At least {{ minLength }} characters. The reason stays in the audit trail.</span>
          <span v-else class="hint">The reason stays in the audit trail.</span>
        </label>
        <label v-if="incidents" class="field">
          <span class="label">Incident <span class="optional">(optional)</span></span>
          <select v-model="incident" class="select">
            <option value="">No incident</option>
            <option v-for="i in incidents" :key="i.id" :value="i.id">{{ i.title }}</option>
          </select>
        </label>
        <ErrorNote :error="error ?? null" />
      </div>
      <footer class="dialog-foot">
        <button type="button" class="btn" @click="emit('close')">Cancel</button>
        <button type="submit" class="btn" :class="danger ? 'btn-danger' : 'btn-primary'" :disabled="!valid || busy">
          <span v-if="busy" class="spinner" />{{ confirmLabel }}
        </button>
      </footer>
    </form>
  </AppDialog>
</template>

<style scoped>
.dialog-form {
  display: flex;
  flex-direction: column;
  min-height: 0;
}
</style>
