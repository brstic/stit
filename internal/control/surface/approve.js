// The whole program of the approval page. It loads nothing from elsewhere.
'use strict'
const approve = document.getElementById('approve')
const refuse = document.getElementById('refuse')
const outcome = document.getElementById('outcome')

const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
const text = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

async function decide(what, body) {
  const answer = await fetch(`${location.pathname}/${what}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), cache: 'no-store', credentials: 'omit' })
  if (answer.ok) return location.reload()
  const error = (await answer.json()).error
  throw new Error(`${error.message} (${error.code})`)
}

async function run(fn) {
  approve.disabled = refuse.disabled = true
  outcome.textContent = ''
  try {
    await fn()
  } catch (e) {
    outcome.textContent = `Not approved: ${e.message}`
    approve.disabled = refuse.disabled = false
  }
}

approve.addEventListener('click', () => run(async () => {
  const options = JSON.parse(approve.dataset.options).publicKey
  options.challenge = bytes(options.challenge)
  options.allowCredentials = options.allowCredentials.map((c) => ({ ...c, id: bytes(c.id) }))
  const got = await navigator.credentials.get({ publicKey: options })
  const r = got.response
  await decide('approve', {
    id: got.id, rawId: text(got.rawId), type: got.type,
    response: { clientDataJSON: text(r.clientDataJSON), authenticatorData: text(r.authenticatorData), signature: text(r.signature), userHandle: r.userHandle ? text(r.userHandle) : undefined },
  })
}))
refuse.addEventListener('click', () => run(() => decide('refuse', {})))
