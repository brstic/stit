// Layout of the exposure graph: a directed graph from the compromised
// identity, over the flows policy allows, to the resources at the end.
//
// The API returns paths (lists of hops). This module turns them into nodes
// and edges and places them in columns. It adds nothing: every node is the
// endpoint of a hop the API reported, every edge is a hop.

import type { ExposurePath } from '@/api/types'

export type NodeRole = 'source' | 'via' | 'target'

export interface GraphNode {
  id: string
  /** The identifier as the API gives it, e.g. "workload:shop-web". */
  ref: string
  label: string
  role: NodeRole
  layer: number
  /** Indexes into the report's paths that pass through this node. */
  paths: number[]
  x: number
  y: number
  w: number
  h: number
}

export interface GraphEdge {
  id: string
  from: string
  to: string
  via: string
  details: string[]
  /** False only when every path over this edge is unconfirmed. */
  confirmed: boolean
  paths: number[]
  /** SVG path data of the curve. */
  d: string
  labelX: number
  labelY: number
}

export interface GraphLayout {
  nodes: GraphNode[]
  edges: GraphEdge[]
  width: number
  height: number
  layers: number
}

export interface LayoutOptions {
  nodeWidth: number
  targetWidth: number
  sourceHeight: number
  viaHeight: number
  targetHeight: number
  gapX: number
  gapY: number
  padding: number
}

export const defaultLayout: LayoutOptions = {
  nodeWidth: 196,
  targetWidth: 268,
  sourceHeight: 64,
  viaHeight: 52,
  targetHeight: 78,
  gapX: 112,
  gapY: 14,
  padding: 12,
}

interface Draft {
  id: string
  ref: string
  label: string
  role: NodeRole
  paths: number[]
  in: Set<string>
  out: Set<string>
  layer: number
  order: number
}

/**
 * Builds the graph. Intermediate nodes are shared between paths (two paths
 * through the same broker meet in one node); the resource at the end of each
 * path is a node of its own, because its limits belong to that path only.
 */
export function buildGraph(paths: ExposurePath[]): { nodes: Draft[]; edges: Omit<GraphEdge, 'd' | 'labelX' | 'labelY'>[] } {
  const nodes = new Map<string, Draft>()
  const edges = new Map<string, Omit<GraphEdge, 'd' | 'labelX' | 'labelY'>>()
  let order = 0
  const node = (id: string, ref: string, label: string, role: NodeRole, path: number): Draft => {
    let n = nodes.get(id)
    if (!n) {
      n = { id, ref, label, role, paths: [], in: new Set(), out: new Set(), layer: 0, order: order++ }
      nodes.set(id, n)
    }
    if (!n.paths.includes(path)) n.paths.push(path)
    return n
  }
  paths.forEach((p, pi) => {
    p.hops.forEach((hop, hi) => {
      const last = hi === p.hops.length - 1
      const from = node(`n:${hop.from}`, hop.from, hop.from, hi === 0 ? 'source' : 'via', pi)
      const to = last ? node(`t:${pi}`, hop.to, p.target, 'target', pi) : node(`n:${hop.to}`, hop.to, hop.to, 'via', pi)
      if (from.id === to.id) return
      from.out.add(to.id)
      to.in.add(from.id)
      const id = `${from.id}>${to.id}|${hop.via}`
      let e = edges.get(id)
      if (!e) {
        e = { id, from: from.id, to: to.id, via: hop.via, details: [], confirmed: false, paths: [] }
        edges.set(id, e)
      }
      if (hop.detail && !e.details.includes(hop.detail)) e.details.push(hop.detail)
      e.confirmed = e.confirmed || p.confirmed
      e.paths.push(pi)
    })
  })
  // A node that something leads into is not where the attacker starts.
  for (const n of nodes.values()) {
    if (n.role === 'source' && n.in.size > 0) n.role = 'via'
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] }
}

function assignLayers(nodes: Draft[]): number {
  const byId = new Map(nodes.map((n) => [n.id, n]))
  // Longest distance from a root; the walk is bounded so that a cycle in
  // reported hops cannot hang the page.
  const depth = new Map<string, number>()
  const visit = (id: string, d: number, guard: number) => {
    if (guard > nodes.length) return
    if ((depth.get(id) ?? -1) >= d) return
    depth.set(id, d)
    for (const next of byId.get(id)?.out ?? []) visit(next, d + 1, guard + 1)
  }
  for (const n of nodes) if (n.in.size === 0) visit(n.id, 0, 0)
  for (const n of nodes) if (!depth.has(n.id)) visit(n.id, 0, 0)
  let max = 0
  for (const n of nodes) {
    n.layer = depth.get(n.id) ?? 0
    max = Math.max(max, n.layer)
  }
  // Resources line up in the last column, whatever the length of their path.
  for (const n of nodes) if (n.role === 'target') n.layer = max
  return max + 1
}

function barycenter(ids: Iterable<string>, pos: Map<string, number>): number | null {
  let sum = 0
  let k = 0
  for (const id of ids) {
    const p = pos.get(id)
    if (p !== undefined) {
      sum += p
      k++
    }
  }
  return k ? sum / k : null
}

/** Orders the nodes of every layer to keep connected nodes near each other. */
function orderLayers(nodes: Draft[], layerCount: number): Draft[][] {
  const layers: Draft[][] = Array.from({ length: layerCount }, () => [])
  for (const n of [...nodes].sort((a, b) => a.order - b.order)) layers[n.layer]!.push(n)
  const sweep = (layer: Draft[], neighbours: (n: Draft) => Iterable<string>, pos: Map<string, number>) => {
    const keyed = layer.map((n, i) => ({ n, key: barycenter(neighbours(n), pos) ?? i, i }))
    keyed.sort((a, b) => a.key - b.key || a.i - b.i)
    keyed.forEach((k, i) => (layer[i] = k.n))
  }
  for (let pass = 0; pass < 2; pass++) {
    const pos = new Map<string, number>()
    const index = () => layers.forEach((l) => l.forEach((n, i) => pos.set(n.id, i)))
    index()
    for (let l = 1; l < layerCount; l++) {
      sweep(layers[l]!, (n) => n.in, pos)
      index()
    }
    for (let l = layerCount - 2; l >= 0; l--) {
      sweep(layers[l]!, (n) => n.out, pos)
      index()
    }
  }
  return layers
}

interface Placed {
  x: number
  y: number
  w: number
  h: number
}

export function layoutGraph(paths: ExposurePath[], options: Partial<LayoutOptions> = {}): GraphLayout {
  const o = { ...defaultLayout, ...options }
  const { nodes: drafts, edges: draftEdges } = buildGraph(paths)
  if (drafts.length === 0) return { nodes: [], edges: [], width: 0, height: 0, layers: 0 }

  const layerCount = assignLayers(drafts)
  const byId = new Map(drafts.map((d) => [d.id, d]))

  // An edge that skips a column gets a waypoint in every column it crosses,
  // so that it is routed between the nodes there instead of through them.
  const waypoints = new Map<string, string[]>()
  const all: Draft[] = [...drafts]
  let order = drafts.length
  for (const e of draftEdges) {
    const from = byId.get(e.from)!
    const to = byId.get(e.to)!
    if (to.layer - from.layer <= 1) continue
    from.out.delete(to.id)
    to.in.delete(from.id)
    const chain: string[] = []
    let prev = from
    for (let l = from.layer + 1; l < to.layer; l++) {
      const w: Draft = { id: `w:${e.id}:${l}`, ref: '', label: '', role: 'via', paths: e.paths, in: new Set([prev.id]), out: new Set(), layer: l, order: order++ }
      prev.out.add(w.id)
      all.push(w)
      chain.push(w.id)
      prev = w
    }
    prev.out.add(to.id)
    to.in.add(prev.id)
    waypoints.set(e.id, chain)
  }
  const isWaypoint = (n: Draft) => n.id.startsWith('w:')

  const layers = orderLayers(all, layerCount)
  const sizeOf = (n: Draft) => {
    if (isWaypoint(n)) return { w: 0, h: 10 }
    if (n.role === 'target') return { w: o.targetWidth, h: o.targetHeight }
    return { w: o.nodeWidth, h: n.role === 'source' ? o.sourceHeight : o.viaHeight }
  }

  // Columns: x by layer.
  const xs: number[] = []
  const widths: number[] = []
  let x = o.padding
  for (let l = 0; l < layerCount; l++) {
    xs.push(x)
    const widest = Math.max(0, ...layers[l]!.map((n) => sizeOf(n).w))
    widths.push(widest)
    x += widest + o.gapX
  }
  const width = x - o.gapX + o.padding

  // The last column is stacked; every earlier column is centred on what it
  // leads to, then pushed down where nodes would overlap.
  const placed = new Map<string, Placed>()
  for (let l = layerCount - 1; l >= 0; l--) {
    const layer = layers[l]!
    let cursor = o.padding
    for (const n of layer) {
      const { w, h } = sizeOf(n)
      const centres = [...n.out].map((id) => placed.get(id)).filter((p): p is Placed => !!p).map((p) => p.y + p.h / 2)
      const wanted = centres.length ? centres.reduce((a, b) => a + b, 0) / centres.length - h / 2 : cursor
      const y = Math.max(cursor, wanted)
      placed.set(n.id, { x: xs[l]!, y, w: isWaypoint(n) ? widths[l]! : w, h })
      cursor = y + h + o.gapY
    }
  }
  const nodes: GraphNode[] = drafts.map((d) => ({ id: d.id, ref: d.ref, label: d.label, role: d.role, layer: d.layer, paths: d.paths, ...placed.get(d.id)! }))
  const height = Math.max(...nodes.map((n) => n.y + n.h)) + o.padding

  const r = (v: number) => Math.round(v * 10) / 10
  const curve = (x1: number, y1: number, x2: number, y2: number) => {
    const bend = Math.max(24, (x2 - x1) / 2)
    return `C${r(x1 + bend)} ${r(y1)} ${r(x2 - bend)} ${r(y2)} ${r(x2)} ${r(y2)}`
  }
  const edges: GraphEdge[] = draftEdges.map((e) => {
    const a = placed.get(e.from)!
    const b = placed.get(e.to)!
    let px = a.x + a.w
    let py = a.y + a.h / 2
    let d = `M${r(px)} ${r(py)}`
    for (const id of waypoints.get(e.id) ?? []) {
      const w = placed.get(id)!
      const wy = w.y + w.h / 2
      d += ` ${curve(px, py, w.x, wy)} H${r(w.x + w.w)}`
      px = w.x + w.w
      py = wy
    }
    const ex = b.x
    const ey = b.y + b.h / 2
    d += ` ${curve(px, py, ex, ey)}`
    return {
      ...e,
      d,
      // On the last stretch, where edges that leave one node have fanned out.
      labelX: r(px + (ex - px) * 0.74),
      labelY: r(py + (ey - py) * 0.84),
    }
  })
  return { nodes, edges, width, height, layers: layerCount }
}

/** Splits "workload:shop-web" into its kind and name; a bare word has no kind. */
export function splitRef(ref: string): { kind: string; name: string } {
  const i = ref.indexOf(':')
  if (i <= 0) return { kind: '', name: ref }
  return { kind: ref.slice(0, i), name: ref.slice(i + 1) }
}
