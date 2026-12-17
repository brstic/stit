<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import Icon from './Icon.vue'

// A modal on the native <dialog>: focus is trapped, Escape closes, and the
// rest of the page is inert while it is open.
const props = defineProps<{ open: boolean; title: string; wide?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const el = ref<HTMLDialogElement>()

watch(
  () => [props.open, el.value] as const,
  ([open, d]) => {
    if (!d) return
    if (open && !d.open) d.showModal()
    else if (!open && d.open) d.close()
  },
  { flush: 'post', immediate: true },
)
onBeforeUnmount(() => el.value?.open && el.value.close())

function onBackdrop(e: MouseEvent) {
  if (e.target === el.value) emit('close')
}
</script>

<template>
  <dialog ref="el" class="dialog" :class="{ wide }" :aria-label="title" @cancel.prevent="emit('close')" @mousedown="onBackdrop">
    <template v-if="open">
      <header class="dialog-head">
        <div class="stack stack-sm">
          <h2>{{ title }}</h2>
          <slot name="lead" />
        </div>
        <button type="button" class="btn btn-ghost btn-icon btn-sm" aria-label="Zatvori" @click="emit('close')"><Icon name="x" /></button>
      </header>
      <slot />
    </template>
  </dialog>
</template>
