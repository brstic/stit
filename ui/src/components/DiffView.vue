<script setup lang="ts">
import { computed } from 'vue'
import { count } from '@/lib/format'
import { diffLines, diffStats, toHunks, trailingSkipped } from '@/lib/diff'

// What an approval of this revision would cover, line by line.
const props = withDefaults(defineProps<{ before: string; after: string; context?: number }>(), { context: 3 })

const lines = computed(() => diffLines(props.before, props.after))
const stats = computed(() => diffStats(lines.value))
const hunks = computed(() => toHunks(lines.value, props.context))
const tail = computed(() => trailingSkipped(lines.value, hunks.value))
const skippedText = (n: number) => count(n, 'neizmenjen red', 'neizmenjena reda', 'neizmenjenih redova')
</script>

<template>
  <div class="diff">
    <div class="diff-summary">
      <span class="add">+{{ stats.added }}</span>
      <span class="del">−{{ stats.removed }}</span>
      <span class="muted">{{ count(hunks.length, 'izmenjeno mesto', 'izmenjena mesta', 'izmenjenih mesta') }}</span>
    </div>
    <div v-if="hunks.length === 0" class="diff-same">Sadržaj je isti.</div>
    <div v-else class="diff-body" role="table" aria-label="Razlika između revizija">
      <template v-for="(h, hi) in hunks" :key="hi">
        <div class="diff-gap" role="row">
          <span role="cell">{{ h.skipped ? skippedText(h.skipped) : 'početak dokumenta' }}</span>
          <span v-if="h.heading" class="diff-heading" role="cell">{{ h.heading }}</span>
        </div>
        <div v-for="(l, li) in h.lines" :key="`${hi}-${li}`" class="diff-line" :class="`is-${l.kind}`" role="row">
          <span class="ln" role="cell" aria-hidden="true">{{ l.a ?? '' }}</span>
          <span class="ln" role="cell" aria-hidden="true">{{ l.b ?? '' }}</span>
          <span class="mark" role="cell">{{ l.kind === 'add' ? '+' : l.kind === 'del' ? '−' : '' }}<span class="sr-only">{{ l.kind === 'add' ? 'dodato' : l.kind === 'del' ? 'uklonjeno' : '' }}</span></span>
          <span class="text" role="cell">{{ l.text }}</span>
        </div>
      </template>
      <div v-if="tail" class="diff-gap" role="row"><span role="cell">{{ skippedText(tail) }}</span></div>
    </div>
  </div>
</template>

<style scoped>
.diff {
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  overflow: hidden;
  background: var(--surface);
}
.diff-summary {
  display: flex;
  gap: var(--s3);
  align-items: center;
  padding: 8px var(--s4);
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
  font-size: var(--text-sm);
  font-variant-numeric: tabular-nums;
}
.add {
  color: var(--ok);
  font-weight: 650;
}
.del {
  color: var(--danger);
  font-weight: 650;
}
.diff-same {
  padding: var(--s5);
  color: var(--text-2);
  font-size: var(--text-sm);
}
.diff-body {
  overflow-x: auto;
  font-family: var(--font-mono);
  font-size: 0.75rem;
  line-height: 1.65;
}
.diff-line,
.diff-gap {
  display: grid;
  grid-template-columns: 44px 44px 22px minmax(max-content, 1fr);
  min-width: max-content;
}
.diff-gap {
  display: flex;
  gap: var(--s4);
  justify-content: space-between;
  padding: 3px var(--s4) 3px 110px;
  background: var(--surface-2);
  color: var(--text-3);
  font-family: var(--font-sans);
  font-size: var(--text-xs);
  border-block: 1px solid var(--border);
}
.diff-gap:first-child {
  border-top: 0;
}
.diff-gap:last-child {
  border-bottom: 0;
}
.diff-heading {
  font-family: var(--font-mono);
  color: var(--text-2);
}
.ln {
  padding: 0 8px;
  text-align: right;
  color: var(--text-3);
  user-select: none;
  border-right: 1px solid var(--border);
  font-variant-numeric: tabular-nums;
}
.mark {
  text-align: center;
  user-select: none;
  font-weight: 700;
}
.text {
  white-space: pre;
  padding-right: var(--s4);
}
.is-add {
  background: var(--diff-add-bg);
}
.is-add .mark {
  color: var(--diff-add-mark);
}
.is-del {
  background: var(--diff-del-bg);
}
.is-del .mark {
  color: var(--diff-del-mark);
}
</style>
