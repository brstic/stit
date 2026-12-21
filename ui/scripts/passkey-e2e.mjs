// The passkey ceremony in a real browser: the console, Chrome's own WebAuthn
// implementation and the control plane of a running stit-demo. Only the
// authenticator is virtual (Chrome DevTools, WebAuthn domain), because no
// machine can touch a security key by itself.
//
// scripts/passkey-e2e.sh starts the demo and runs this. STIT_URL must use
// localhost: a passkey belongs to a name.
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'

const base = process.env.STIT_URL ?? 'http://localhost:8088'
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' })

async function person(subject) {
  const context = await browser.newContext()
  const page = await context.newPage()
  await page.goto(`${base}/sign-in`)
  await page.locator('button.user', { hasText: `· ${subject}` }).click()
  await page.waitForURL((u) => !u.pathname.startsWith('/sign-in'))
  return page
}

async function authenticator(page, verified) {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: verified, automaticPresenceSimulation: true },
  })
  return { credentials: async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials }
}

/** Opens the revocation form of the incident centre and submits it. */
async function askToRevoke(page, account) {
  await page.goto(`${base}/incidents`)
  await page.getByRole('button', { name: 'Revoke account' }).first().click()
  const dialog = page.getByRole('dialog')
  await dialog.locator('input').first().fill(account)
  await dialog.locator('textarea').first().fill('passkey end-to-end test')
  await submit(dialog)
  return dialog
}
const submit = (dialog) => dialog.locator('button[type=submit]').click()

try {
  // pera is an operator who signed in with a password.
  const page = await person('pera')
  const device = await authenticator(page, true)
  const dialog = await askToRevoke(page, 'kosta')
  await dialog.getByText('strong_authentication_required').waitFor()
  await dialog.getByRole('button', { name: 'Confirm with a passkey' }).click()
  await dialog.getByText('Confirmed. Repeat the action.').waitFor()
  assert.equal((await device.credentials()).length, 1, 'one passkey was registered')
  const [accepted] = await Promise.all([page.waitForResponse((r) => r.url().includes('/revoke') && r.request().method() === 'POST'), submit(dialog)])
  assert.equal(accepted.status(), 202, 'the change passes after the passkey')
  console.log('ok   refused, confirmed with a new passkey, accepted')

  // The same person in another session has proved nothing.
  const other = await person('pera')
  await authenticator(other, true)
  const second = await askToRevoke(other, 'kosta')
  await second.getByText('strong_authentication_required').waitFor()
  await second.getByRole('button', { name: 'Confirm with a passkey' }).click()
  // Its authenticator does not hold the registered passkey, and a session
  // without a step-up may not register another.
  await second.getByText('Confirmation failed.').waitFor({ timeout: 60_000 })
  console.log('ok   another session with another authenticator is refused')
  console.log('passkey ceremony: passed')
} finally {
  await browser.close()
}
