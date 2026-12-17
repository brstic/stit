import { describe, expect, it } from 'vitest'
import type { ExposurePath } from '@/api/types'
import { buildGraph, layoutGraph, splitRef } from './graph'

function path(target: string, hops: [string, string, string][], more: Partial<ExposurePath> = {}): ExposurePath {
  return {
    target,
    kind: 'data',
    access: ['read'],
    scope: 'object',
    hops: hops.map(([from, to, via]) => ({ from, to, via })),
    bound: { summary: '' },
    grantedBy: [],
    confirmed: true,
    severity: 'low',
    ...more,
  }
}

// The shape the control plane reports for the Workshop web shop.
const shop: ExposurePath[] = [
  path('files:shop/uploads', [['workload:shop-web', 'files:shop/uploads', 'holds']], { kind: 'files', severity: 'high' }),
  path('purchase via license-broker', [
    ['workload:shop-web', 'broker:license-broker', 'operation'],
    ['broker:license-broker', 'purchase', 'operation'],
  ]),
  path('external:api.payments.example', [['workload:shop-web', 'external:api.payments.example', 'egress']], { kind: 'external' }),
  path('order via orders-broker', [
    ['workload:shop-web', 'broker:orders-broker', 'operation'],
    ['broker:orders-broker', 'order', 'operation'],
  ]),
  path('order search via orders-broker', [
    ['workload:shop-web', 'broker:orders-broker', 'operation'],
    ['broker:orders-broker', 'order', 'operation'],
  ], { confirmed: false }),
]

describe('buildGraph', () => {
  it('has one source, shares intermediate nodes and keeps one resource per path', () => {
    const g = buildGraph(shop)
    expect(g.nodes.filter((n) => n.role === 'source').map((n) => n.ref)).toEqual(['workload:shop-web'])
    expect(g.nodes.filter((n) => n.role === 'via').map((n) => n.ref).sort()).toEqual(['broker:license-broker', 'broker:orders-broker'])
    // Two paths end in "order" with different limits: two resource nodes.
    expect(g.nodes.filter((n) => n.role === 'target')).toHaveLength(shop.length)
    expect(g.nodes.find((n) => n.id === 't:3')!.label).toBe('order via orders-broker')
  })

  it('merges a hop that several paths share and remembers which paths use it', () => {
    const g = buildGraph(shop)
    const shared = g.edges.filter((e) => e.from === 'n:workload:shop-web' && e.to === 'n:broker:orders-broker')
    expect(shared).toHaveLength(1)
    expect(shared[0]!.paths).toEqual([3, 4])
  })

  it('draws an edge as unconfirmed only when no confirmed path uses it', () => {
    const g = buildGraph(shop)
    expect(g.edges.find((e) => e.to === 'n:broker:orders-broker')!.confirmed).toBe(true)
    expect(g.edges.find((e) => e.to === 't:4')!.confirmed).toBe(false)
    expect(g.edges.find((e) => e.to === 't:3')!.confirmed).toBe(true)
  })

  it('adds nothing the paths did not report', () => {
    const g = buildGraph(shop)
    const hops = shop.reduce((n, p) => n + p.hops.length, 0)
    expect(g.edges.reduce((n, e) => n + e.paths.length, 0)).toBe(hops)
    expect(buildGraph([])).toEqual({ nodes: [], edges: [] })
  })

  it('treats every starting point as a source: a network path does not start at the workload', () => {
    const g = buildGraph([path('service:admin-ssh', [['network', 'service:admin-ssh', 'listener']], { confirmed: false }), shop[0]!])
    expect(g.nodes.filter((n) => n.role === 'source').map((n) => n.ref).sort()).toEqual(['network', 'workload:shop-web'])
  })
})

describe('layoutGraph', () => {
  const l = layoutGraph(shop)
  const node = (id: string) => l.nodes.find((n) => n.id === id)!

  it('puts the source in the first column and every resource in the last', () => {
    expect(l.layers).toBe(3)
    expect(node('n:workload:shop-web').layer).toBe(0)
    expect(node('n:broker:orders-broker').layer).toBe(1)
    for (const n of l.nodes.filter((x) => x.role === 'target')) expect(n.layer).toBe(2)
  })

  it('never overlaps two nodes of a column and stays inside its bounds', () => {
    for (let layer = 0; layer < l.layers; layer++) {
      const col = l.nodes.filter((n) => n.layer === layer).sort((a, b) => a.y - b.y)
      for (let i = 1; i < col.length; i++) expect(col[i]!.y).toBeGreaterThanOrEqual(col[i - 1]!.y + col[i - 1]!.h)
    }
    for (const n of l.nodes) {
      expect(n.x).toBeGreaterThanOrEqual(0)
      expect(n.y).toBeGreaterThanOrEqual(0)
      expect(n.x + n.w).toBeLessThanOrEqual(l.width)
      expect(n.y + n.h).toBeLessThanOrEqual(l.height)
    }
  })

  it('moves left to right: every edge ends in a later column', () => {
    for (const e of l.edges) expect(node(e.to).layer).toBeGreaterThan(node(e.from).layer)
  })

  it('keeps the resources of one broker next to each other', () => {
    const ys = l.nodes.filter((n) => n.role === 'target').sort((a, b) => a.y - b.y).map((n) => n.id)
    expect(Math.abs(ys.indexOf('t:3') - ys.indexOf('t:4'))).toBe(1)
  })

  it('routes an edge that skips a column around the nodes of that column', () => {
    const direct = l.edges.find((e) => e.from === 'n:workload:shop-web' && e.to === 't:0')!
    // The waypoint adds a horizontal stretch across the middle column.
    expect(direct.d).toMatch(/ H\d/)
    const m = / H([\d.]+)/.exec(direct.d)!
    const before = direct.d.slice(0, direct.d.indexOf(' H')).trim().split(' ')
    const wy = Number(before[before.length - 1])
    for (const via of l.nodes.filter((n) => n.layer === 1)) {
      expect(wy < via.y || wy > via.y + via.h).toBe(true)
    }
    expect(Number(m[1])).toBeGreaterThan(node('n:workload:shop-web').x)
  })

  it('is deterministic', () => {
    expect(layoutGraph(shop)).toEqual(l)
  })

  it('lays out nothing for no paths', () => {
    expect(layoutGraph([])).toEqual({ nodes: [], edges: [], width: 0, height: 0, layers: 0 })
  })

  it('survives hops that form a cycle', () => {
    const cyc = layoutGraph([path('x', [['a', 'b', 'access'], ['b', 'a', 'access'], ['a', 'x', 'access']])])
    expect(cyc.nodes.length).toBeGreaterThan(0)
    expect(Number.isFinite(cyc.width) && Number.isFinite(cyc.height)).toBe(true)
  })
})

describe('splitRef', () => {
  it('separates the kind from the name', () => {
    expect(splitRef('workload:shop-web')).toEqual({ kind: 'workload', name: 'shop-web' })
    expect(splitRef('files:shop/uploads')).toEqual({ kind: 'files', name: 'shop/uploads' })
    expect(splitRef('purchase')).toEqual({ kind: '', name: 'purchase' })
    expect(splitRef('external:api.example:443')).toEqual({ kind: 'external', name: 'api.example:443' })
  })
})
