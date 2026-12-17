<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { ExposurePath } from '@/api/types'
import { defaultLayout, layoutGraph, splitRef, type GraphNode } from '@/lib/graph'
import { accessLabel, refKindLabel, resourceKindLabel, severityLabel, viaLabel } from '@/lib/labels'
import Icon from './Icon.vue'
import type { IconName } from './icons'

// The exposure graph: from the compromised identity on the left, over what
// policy allows, to the resources on the right. Everything drawn is a hop of
// a path the API reported.
const props = defineProps<{ paths: ExposurePath[]; selected: number | null }>()
const emit = defineEmits<{ 'update:selected': [index: number | null] }>()

const host = ref<HTMLElement>()
const available = ref(0)
let observer: ResizeObserver | undefined
onMounted(() => {
  if (!host.value) return
  available.value = host.value.clientWidth
  observer = new ResizeObserver((entries) => {
    const w = entries[0]?.contentRect.width
    if (w) available.value = w
  })
  observer.observe(host.value)
})
onBeforeUnmount(() => observer?.disconnect())

const layout = computed(() => {
  // First pass to learn the number of columns, then spread them over the
  // width there is; below the minimum the panel scrolls sideways instead.
  const probe = layoutGraph(props.paths)
  if (probe.layers < 2 || !available.value) return probe
  const fixed = probe.width - (probe.layers - 1) * defaultLayout.gapX
  const gapX = Math.max(72, Math.min(240, Math.floor((available.value - fixed) / (probe.layers - 1))))
  return gapX === defaultLayout.gapX ? probe : layoutGraph(props.paths, { gapX })
})

const hovered = ref<string | null>(null)
const activePaths = computed<Set<number> | null>(() => {
  if (hovered.value) {
    const n = layout.value.nodes.find((x) => x.id === hovered.value)
    if (n) return new Set(n.paths)
  }
  return props.selected === null ? null : new Set([props.selected])
})
const isActive = (paths: number[]) => activePaths.value !== null && paths.some((p) => activePaths.value!.has(p))
const isDimmed = (paths: number[]) => activePaths.value !== null && !isActive(paths)

function pathOf(n: GraphNode): ExposurePath | undefined {
  return n.role === 'target' ? props.paths[n.paths[0] ?? -1] : undefined
}

const kindIcons: Record<string, IconName> = {
  workload: 'cpu',
  broker: 'swap',
  files: 'folder',
  external: 'globe',
  service: 'server',
  network: 'network',
  group: 'users',
  role: 'users',
  user: 'user',
  agent: 'bot',
  secret: 'key',
  data: 'database',
}
function iconOf(n: GraphNode): IconName {
  const p = pathOf(n)
  if (p) return kindIcons[p.kind] ?? 'database'
  const { kind, name } = splitRef(n.ref)
  return kindIcons[kind || name] ?? 'database'
}
function kindOf(n: GraphNode): string {
  const p = pathOf(n)
  if (p) return resourceKindLabel(p.kind)
  const { kind, name } = splitRef(n.ref)
  return refKindLabel(kind || name)
}
function nameOf(n: GraphNode): string {
  const { kind, name } = splitRef(n.label)
  return kind ? name : n.label
}

function select(n: GraphNode) {
  if (n.role !== 'target') return
  const index = n.paths[0] ?? null
  emit('update:selected', props.selected === index ? null : index)
}
</script>

<template>
  <div ref="host" class="graph-host">
    <div class="graph" :style="{ width: `${layout.width}px`, height: `${layout.height}px` }">
      <svg class="edges" :width="layout.width" :height="layout.height" aria-hidden="true">
        <g v-for="e in layout.edges" :key="e.id" class="edge" :class="{ 'is-unconfirmed': !e.confirmed, 'is-active': isActive(e.paths), 'is-dimmed': isDimmed(e.paths) }">
          <path :d="e.d" />
          <text :x="e.labelX" :y="e.labelY" text-anchor="middle" dominant-baseline="middle">{{ viaLabel(e.via) }}</text>
        </g>
      </svg>

      <component
        :is="n.role === 'target' ? 'button' : 'div'"
        v-for="n in layout.nodes"
        :key="n.id"
        class="node"
        :class="[
          `is-${n.role}`,
          pathOf(n) ? `sev-${pathOf(n)!.severity}` : '',
          { 'is-unconfirmed': pathOf(n) && !pathOf(n)!.confirmed, 'is-selected': n.role === 'target' && selected === n.paths[0], 'is-dimmed': isDimmed(n.paths) },
        ]"
        :style="{ left: `${n.x}px`, top: `${n.y}px`, width: `${n.w}px`, height: `${n.h}px` }"
        :type="n.role === 'target' ? 'button' : undefined"
        :aria-pressed="n.role === 'target' ? selected === n.paths[0] : undefined"
        @click="select(n)"
        @mouseenter="hovered = n.id"
        @mouseleave="hovered = null"
        @focus="hovered = n.id"
        @blur="hovered = null"
      >
        <span class="node-icon"><Icon :name="iconOf(n)" /></span>
        <span class="node-text">
          <span class="node-kind">
            {{ n.role === 'source' ? `Polazna tačka · ${kindOf(n)}` : kindOf(n) }}
          </span>
          <span class="node-name" :title="n.label">{{ nameOf(n) }}</span>
          <span v-if="pathOf(n)" class="node-meta">
            <span>{{ pathOf(n)!.access.map(accessLabel).join(' + ') }}</span>
            <span class="sev">{{ pathOf(n)!.confirmed ? severityLabel(pathOf(n)!.severity) : 'Nepotvrđeno' }}</span>
          </span>
        </span>
      </component>
    </div>
  </div>
  <div class="legend" aria-hidden="true">
    <span><i class="line" />put koji politika dozvoljava</span>
    <span><i class="line dashed" />put bez važećeg dokaza</span>
    <span><i class="swatch high" />visoka ozbiljnost</span>
    <span><i class="swatch medium" />srednja</span>
  </div>
</template>

<style scoped>
.graph-host {
  overflow-x: auto;
  padding: var(--s2) 0;
}
.graph {
  position: relative;
  margin: 0 auto;
}
.edges {
  position: absolute;
  inset: 0;
  overflow: visible;
}
.edge path {
  fill: none;
  stroke: var(--border-strong);
  stroke-width: 1.5;
  transition:
    stroke 0.12s,
    opacity 0.12s;
}
.edge text {
  font-size: 10.5px;
  font-weight: 550;
  fill: var(--text-3);
  paint-order: stroke;
  stroke: var(--surface);
  stroke-width: 5px;
  stroke-linejoin: round;
}
.edge.is-unconfirmed path {
  stroke-dasharray: 5 4;
}
.edge.is-active path {
  stroke: var(--brand);
  stroke-width: 2;
}
.edge.is-active text {
  fill: var(--brand-text);
}
.edge.is-dimmed {
  opacity: 0.5;
}

.node {
  position: absolute;
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 12px;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-md);
  background: var(--surface);
  color: var(--text);
  text-align: left;
  transition:
    border-color 0.12s,
    box-shadow 0.12s,
    opacity 0.12s;
}
.node.is-dimmed {
  opacity: 0.62;
}
.node-icon {
  flex: none;
  width: 28px;
  height: 28px;
  display: grid;
  place-items: center;
  border-radius: 7px;
  background: var(--surface-3);
  color: var(--text-2);
}
.node-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
  gap: 1px;
}
.node-kind {
  font-size: 0.6875rem;
  font-weight: 600;
  letter-spacing: 0.02em;
  color: var(--text-3);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.node-name {
  font-size: var(--text-sm);
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.node-meta {
  display: flex;
  gap: 8px;
  font-size: var(--text-xs);
  color: var(--text-2);
  white-space: nowrap;
}
.node-meta .sev {
  font-weight: 600;
}

.node.is-source {
  background: var(--text);
  border-color: var(--text);
  color: var(--bg);
}
.node.is-source .node-icon {
  background: color-mix(in srgb, var(--bg) 16%, transparent);
  color: var(--bg);
}
.node.is-source .node-kind {
  color: color-mix(in srgb, var(--bg) 70%, transparent);
}

.node.is-target {
  border-left-width: 4px;
  padding-left: 10px;
  cursor: pointer;
}
.node.is-target:hover {
  border-color: var(--text-3);
  box-shadow: var(--shadow-sm);
}
.node.sev-high,
.node.sev-critical {
  border-left-color: var(--danger-solid);
}
.node.sev-high .sev,
.node.sev-critical .sev {
  color: var(--danger);
}
.node.sev-medium {
  border-left-color: var(--warn);
}
.node.sev-medium .sev {
  color: var(--warn);
}
.node.is-unconfirmed {
  border-style: dashed;
  border-left-style: solid;
  border-left-color: var(--unknown);
  background-image: repeating-linear-gradient(135deg, var(--unknown-hatch) 0 2px, transparent 2px 9px);
}
.node.is-unconfirmed .sev {
  color: var(--unknown);
}
.node.is-selected,
.node.is-selected:hover {
  border-color: var(--brand);
  box-shadow: 0 0 0 1px var(--brand);
}
.node.is-selected.sev-high,
.node.is-selected.sev-critical {
  border-left-color: var(--danger-solid);
}
.node.is-selected.sev-medium {
  border-left-color: var(--warn);
}

.legend {
  display: flex;
  flex-wrap: wrap;
  gap: var(--s2) var(--s5);
  padding-top: var(--s3);
  font-size: var(--text-xs);
  color: var(--text-3);
}
.legend span {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.line {
  width: 22px;
  border-top: 1.5px solid var(--border-strong);
}
.line.dashed {
  border-top-style: dashed;
}
.swatch {
  width: 4px;
  height: 12px;
  border-radius: 2px;
}
.swatch.high {
  background: var(--danger-solid);
}
.swatch.medium {
  background: var(--warn);
}
</style>
