<script setup lang="ts">
import { computed } from 'vue'

// A plain text editor for the policy source, with the line count a reviewer
// would see in the diff.
const props = defineProps<{ modelValue: string; rows?: number; readonly?: boolean; labelledby?: string }>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()
const lines = computed(() => (props.modelValue ? props.modelValue.split('\n').length : 0))

function onKeydown(e: KeyboardEvent) {
  // Tab indents instead of leaving the field; Escape then Tab leaves it.
  if (e.key !== 'Tab' || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey || props.readonly) return
  const el = e.target as HTMLTextAreaElement
  if (el.dataset.escape === '1') {
    delete el.dataset.escape
    return
  }
  e.preventDefault()
  const { selectionStart: s, selectionEnd: t, value } = el
  emit('update:modelValue', value.slice(0, s) + '  ' + value.slice(t))
  requestAnimationFrame(() => el.setSelectionRange(s + 2, s + 2))
}
function onEscape(e: KeyboardEvent) {
  ;(e.target as HTMLTextAreaElement).dataset.escape = '1'
}
</script>

<template>
  <div class="editor">
    <textarea
      class="textarea code"
      :value="modelValue"
      :rows="rows ?? 24"
      :readonly="readonly"
      :aria-labelledby="labelledby"
      spellcheck="false"
      autocapitalize="off"
      autocomplete="off"
      wrap="off"
      @input="emit('update:modelValue', ($event.target as HTMLTextAreaElement).value)"
      @keydown="onKeydown"
      @keydown.esc="onEscape"
    />
    <div class="editor-foot">
      <span>YAML · {{ lines }} lines</span>
      <span v-if="!readonly">Tab indents the line; Esc then Tab leaves the field</span>
    </div>
  </div>
</template>

<style scoped>
.editor {
  display: flex;
  flex-direction: column;
}
.textarea {
  border-radius: var(--radius-md) var(--radius-md) 0 0;
  min-height: 320px;
}
.editor-foot {
  display: flex;
  justify-content: space-between;
  gap: var(--s3);
  padding: 5px 10px;
  border: 1px solid var(--border-strong);
  border-top: 0;
  border-radius: 0 0 var(--radius-md) var(--radius-md);
  background: var(--surface-2);
  font-size: var(--text-xs);
  color: var(--text-3);
}
</style>
