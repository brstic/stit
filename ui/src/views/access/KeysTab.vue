<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Passkey } from '@/api/types'
import { api, ROLE, session } from '@/auth/session'
import AppDialog from '@/components/AppDialog.vue'
import DataState from '@/components/DataState.vue'
import ErrorNote from '@/components/ErrorNote.vue'
import Icon from '@/components/Icon.vue'
import ReasonDialog from '@/components/ReasonDialog.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TimeText from '@/components/TimeText.vue'
import { toast } from '@/composables/ui'
import { useAction, useLoad } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { addKey, SPARE_KEYS, stepUp } from '@/lib/passkey'

const keys = useLoad(() => api.passkeys.list())
const list = computed(() => keys.data.value?.passkeys ?? [])
const off = computed(() => keys.error.value?.code === 'passkeys_off')
const hardware = computed(() => list.value.filter((k) => k.hardware).length)
const wanted = computed(() => Math.max(SPARE_KEYS, keys.data.value?.required ?? 0))

function kind(k: Passkey): string {
  if (k.hardware) return k.model ?? 'Bound to its device'
  return keys.data.value?.attestation ? 'Not a recognised hardware key' : 'Synchronised'
}

const adding = useAction()
async function add() {
  const done = await adding.run(async () => {
    await addKey(api.passkeys, list.value.length > 0)
    return true
  })
  await keys.reload()
  if (done) toast.ok('Key registered', 'Keep it apart from the other one.')
}

const target = ref<Passkey | null>(null)
const removing = useAction()
async function remove() {
  const k = target.value
  if (!k) return
  const done = await removing.run(async () => {
    await stepUp(api.passkeys, navigator.credentials, k.id)
    return api.passkeys.remove(k.id)
  })
  if (done) {
    target.value = null
    toast.ok('Key removed', 'It proves nothing any more.')
    await keys.reload()
  }
}

const canReset = session.hasRole(ROLE.reviewer)
const person = ref('')
const asking = ref(false)
const resetting = useAction()
async function reset(p: { reason: string }) {
  const who = person.value.trim()
  const r = await resetting.run(() => api.passkeys.reset(who, p.reason))
  if (r) {
    asking.value = false
    person.value = ''
    toast.ok('Keys removed', `${who} can register new ones after signing in again.`)
  }
}
</script>

<template>
  <div class="stack stack-lg">
    <section class="card">
      <header class="card-head">
        <div>
          <h2>My keys</h2>
          <div class="sub">Passkeys and hardware keys that confirm your sensitive changes.</div>
        </div>
        <button v-if="keys.data.value" type="button" class="btn btn-primary btn-sm" :disabled="adding.busy.value" @click="add"><span v-if="adding.busy.value" class="spinner" /><Icon v-else name="key" />Add a key</button>
      </header>
      <div v-if="off" class="card-body muted">Passkeys are not configured on this control plane; your identity provider decides how you sign in.</div>
      <template v-else>
        <div v-if="keys.data.value && hardware < wanted || adding.error.value" class="card-body stack">
          <div v-if="keys.data.value && hardware < wanted" class="callout is-warn" data-test="spare">
            <Icon name="alert" />
            <div>
              You have {{ count(hardware, 'hardware key', 'hardware keys') }}; keep {{ wanted }}, in two places. With a single key, losing it locks you out until somebody else resets your keys.
              <template v-if="keys.data.value.required">Approving and releasing policy needs {{ keys.data.value.required }}.</template>
              <template v-if="keys.data.value.attestation">Only models your organisation accepts count. When the browser asks whether this site may see the make and model of your key, allow it.</template>
            </div>
          </div>
          <ErrorNote :error="adding.error.value" />
        </div>
        <DataState :loading="keys.loading.value" :error="keys.error.value" :empty="list.length === 0" :rows="2" icon="key" empty-title="No keys" empty-text="Add the first one right after signing in." @retry="keys.reload()">
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Kind</th>
                  <th>Registered</th>
                  <th>Last used</th>
                  <th><span class="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="k in list" :key="k.id">
                  <td class="mono" :title="k.id">{{ k.id.slice(0, 12) }}…</td>
                  <td><StatusBadge :tone="k.hardware ? 'ok' : 'neutral'">{{ kind(k) }}</StatusBadge></td>
                  <td class="nowrap"><TimeText v-if="k.created" :at="k.created" mode="datetime" /><template v-else>—</template></td>
                  <td class="nowrap"><TimeText v-if="k.lastUsed" :at="k.lastUsed" /><span v-else class="muted">never tried</span></td>
                  <td class="actions"><button v-if="list.length > 1" type="button" class="btn btn-danger-quiet btn-sm" @click="removing.reset(); target = k"><Icon name="ban" />Remove</button></td>
                </tr>
              </tbody>
            </table>
          </div>
        </DataState>
      </template>
    </section>

    <section v-if="canReset && !off" class="card">
      <header class="card-head">
        <div>
          <h2>Somebody lost every key</h2>
          <div class="sub">Removes all their keys. They register new ones after a fresh sign-in, so make sure who is asking.</div>
        </div>
      </header>
      <form class="card-body row" @submit.prevent="resetting.reset(); asking = true">
        <label class="field grow">
          <span class="label">Account</span>
          <input v-model="person" class="input" required spellcheck="false" autocomplete="off" />
        </label>
        <button type="submit" class="btn btn-danger-quiet" :disabled="!person.trim()">Reset keys</button>
      </form>
    </section>

    <AppDialog :open="!!target" title="Remove key" @close="target = null">
      <div class="dialog-body">
        <p>Confirm with <strong>another</strong> of your keys. The removed key stops working at once, and so does everything it has confirmed.</p>
        <ErrorNote :error="removing.error.value" />
      </div>
      <footer class="dialog-foot">
        <button type="button" class="btn" @click="target = null">Cancel</button>
        <button type="button" class="btn btn-danger" :disabled="removing.busy.value" @click="remove"><span v-if="removing.busy.value" class="spinner" />Confirm and remove</button>
      </footer>
    </AppDialog>
    <ReasonDialog
      :open="asking"
      :title="`Reset the keys of ${person.trim()}`"
      confirm-label="Reset keys"
      danger
      :busy="resetting.busy.value"
      :error="resetting.error.value"
      reason-label="How you know it is this person"
      placeholder="e.g. came to the office with an identity card"
      @close="asking = false"
      @submit="reset"
    />
  </div>
</template>
