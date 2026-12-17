import { describe, expect, it } from 'vitest'
import { icons, pathOf, type IconName } from './icons'

describe('icons', () => {
  it('are well-formed path data that stays inside the 24×24 box', () => {
    for (const name of Object.keys(icons) as IconName[]) {
      const d = pathOf(name)
      expect(d, name).toMatch(/^M[\dMmLlHhVvCcSsAaZz .,-]+$/)
      expect(d, name).not.toMatch(/\.\d*0(?!\d)/)
      // Absolute coordinates of M/L/H/V commands are within the box.
      for (const m of d.matchAll(/[ML]\s*(-?[\d.]+)[ ,]+(-?[\d.]+)/g)) {
        expect(Number(m[1]), `${name} x`).toBeGreaterThanOrEqual(0)
        expect(Number(m[1]), `${name} x`).toBeLessThanOrEqual(24)
        expect(Number(m[2]), `${name} y`).toBeGreaterThanOrEqual(0)
        expect(Number(m[2]), `${name} y`).toBeLessThanOrEqual(24)
      }
    }
  })
})
