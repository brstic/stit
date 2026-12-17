// Takes the screenshots of the console for the documentation.
//
// They are pictures of the real console against a running `stit-demo`: the
// script signs in through the demo sign-in, clicks through the same screens a
// person would and saves what the browser shows. Nothing is mocked.
//
//   go run ./cmd/stit-demo -ui ui/dist          # in one terminal
//   pnpm -C ui screenshots                      # in another
//
// STIT_URL   where stit-demo listens       (default http://127.0.0.1:8088)
// STIT_SHOTS where the PNG files are saved (default docs/img/screens)
// STIT_ONLY  comma-separated names to take (default: all)
//
// The browser is the Chrome installed on this machine (playwright-core brings
// no browser of its own); set CHROME to the path of another Chromium build.

import { mkdir } from 'node:fs/promises'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'

const here = dirname(fileURLToPath(import.meta.url))
const base = (process.env.STIT_URL ?? 'http://127.0.0.1:8088').replace(/\/$/, '')
const out = resolve(process.env.STIT_SHOTS ?? resolve(here, '../../docs/img/screens'))
const only = (process.env.STIT_ONLY ?? '').split(',').map((s) => s.trim()).filter(Boolean)
const wanted = (name) => only.length === 0 || only.includes(name)

const VIEWPORT = { width: 1440, height: 900 }

async function settle(page) {
  await page.waitForLoadState('networkidle')
  await page.waitForFunction(() => !document.querySelector('.skeleton') && !document.querySelector('.page .spinner'), null, { timeout: 15_000 })
  await page.evaluate(() => document.fonts.ready)
  // Transitions (hover states, dialogs) are short; let them finish.
  await page.waitForTimeout(250)
}

async function shot(page, name) {
  await settle(page)
  await page.mouse.move(0, 0)
  const path = resolve(out, `${name}.png`)
  await page.screenshot({ path, type: 'png' })
  console.log(`  ${name}.png`)
}

async function signIn(context, subject) {
  const page = await context.newPage()
  await page.goto(`${base}/prijava`)
  await page.locator('button.user', { hasText: `· ${subject}` }).click()
  await page.waitForURL((url) => !url.pathname.startsWith('/prijava'), { timeout: 15_000 })
  await settle(page)
  return page
}

/** Calls the API as the signed-in user, to find the things to open. */
function api(page, path) {
  return page.evaluate(async (p) => {
    const res = await fetch(p, { headers: { Authorization: `Bearer ${sessionStorage.getItem('stit.token')}` } })
    if (!res.ok) throw new Error(`${p}: ${res.status}`)
    return res.json()
  }, path)
}

async function main() {
  const health = await fetch(`${base}/healthz`).catch(() => null)
  if (!health?.ok) {
    console.error(`stit-demo is not answering at ${base}. Start it with:\n  go run ./cmd/stit-demo -ui ui/dist`)
    process.exit(1)
  }
  await mkdir(out, { recursive: true })

  const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' })
  const newContext = (colorScheme) =>
    browser.newContext({ viewport: VIEWPORT, deviceScaleFactor: 2, locale: 'sr-Latn-RS', timezoneId: 'Europe/Belgrade', colorScheme, reducedMotion: 'reduce' })

  try {
    console.log(`Screenshots of ${base} → ${out}`)

    // ---- the operator's view ------------------------------------------------
    const light = await newContext('light')
    const page = await signIn(light, 'oto')

    if (wanted('home')) {
      await page.goto(`${base}/`)
      await shot(page, 'home')
    }

    if (wanted('exposure')) {
      await page.goto(`${base}/kompromitacija/shop-public`)
      await settle(page)
      // Select the most severe path, as someone reading the graph would.
      await page.locator('.node.is-target.sev-high').first().click()
      await shot(page, 'exposure')
    }

    if (wanted('policy-rollout')) {
      const { releases } = await api(page, '/v1/releases')
      const release = releases.find((r) => r.state === 'rolling') ?? releases[0]
      if (!release) throw new Error('the demo has no release to show')
      await page.goto(`${base}/objave/${release.id}`)
      await shot(page, 'policy-rollout')
    }

    if (wanted('incident')) {
      await page.goto(`${base}/incidenti`)
      await shot(page, 'incident')
    }

    if (wanted('sessions')) {
      await page.goto(`${base}/pristup/sesije`)
      await shot(page, 'sessions')
    }
    await light.close()

    // ---- the same home screen in the dark theme -----------------------------------
    if (wanted('home-dark')) {
      const dark = await newContext('dark')
      const darkPage = await signIn(dark, 'oto')
      await darkPage.goto(`${base}/`)
      await shot(darkPage, 'home-dark')
      await dark.close()
    }

    // ---- the service owner walks the onboarding wizard ------------------------------
    if (wanted('wizard')) {
      const owner = await newContext('light')
      const wizard = await signIn(owner, 'olga')
      await wizard.goto(`${base}/uvodjenje?korak=politika`)
      await settle(wizard)
      // A real edit: shorter administrative sessions that need a fresh sign-in.
      const editor = wizard.locator('textarea.code')
      const source = await editor.inputValue()
      const edited = source.replace('  requireDevice: true\n  maxSessionSeconds: 3600', '  requireDevice: true\n  requireFreshAuthSeconds: 900\n  maxSessionSeconds: 1800')
      if (edited === source) throw new Error('the example policy no longer contains the lines this script edits')
      await editor.fill(edited)
      await wizard.getByRole('button', { name: /^Dalje/ }).click()
      await wizard.getByRole('button', { name: 'Proveri politiku' }).click()
      await wizard.locator('.badge', { hasText: 'Politika je ispravna' }).waitFor()
      await wizard.getByRole('button', { name: /^Dalje/ }).click()
      await wizard.getByRole('button', { name: 'Pokreni simulaciju' }).click()
      await wizard.locator('.sim-stats').waitFor()
      await shot(wizard, 'wizard')
      await owner.close()
    }
  } finally {
    await browser.close()
  }
}

main().catch((e) => {
  console.error(e)
  process.exit(1)
})
