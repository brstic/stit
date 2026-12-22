<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import type { ApiError } from '@/api/client'
import { ref } from 'vue'
import { api, session } from '@/auth/session'
import { stepUp } from '@/lib/passkey'
import { errorText } from '@/lib/labels'
import Icon from './Icon.vue'

// A refused or failed change, next to the form that asked for it. The code
// and the request id are shown so that the refusal can be found in the trail.
const props = defineProps<{ error: ApiError | null }>()
const route = useRoute()
const text = computed(() => (props.error ? errorText(props.error.code, props.error.message) : ''))
const needsSignIn = computed(() => props.error?.code === 'fresh_authentication_required')
const needsPasskey = computed(() => props.error?.code === 'strong_authentication_required')
// Confirming with a passkey makes this sign-in strong for a while; the
// person repeats the change afterwards.
const passkey = ref<'idle' | 'busy' | 'done' | 'failed'>('idle')
async function confirmWithPasskey() {
  passkey.value = 'busy'
  try {
    await stepUp(api.passkeys)
    passkey.value = 'done'
  } catch {
    passkey.value = 'failed'
  }
}
// The API's own wording, when the console has a translation and both add something.
const original = computed(() => (props.error && text.value !== props.error.message && props.error.status > 0 ? props.error.message : ''))
</script>

<template>
  <div v-if="error" class="callout is-danger" role="alert">
    <Icon name="alert" />
    <div class="grow stack stack-sm">
      <div>
        <strong>{{ text }}</strong>
      </div>
      <div v-if="original" class="detail">{{ original }}</div>
      <div class="row row-tight meta">
        <code>{{ error.code }}</code>
        <span v-if="error.requestId">request <code>{{ error.requestId }}</code></span>
        <span v-if="error.retryAfter !== undefined">try again in {{ error.retryAfter }} s</span>
      </div>
      <div v-if="needsPasskey" class="row row-tight">
        <button type="button" class="btn btn-sm" :disabled="passkey === 'busy' || passkey === 'done'" @click="confirmWithPasskey">Confirm with a passkey</button>
        <span v-if="passkey === 'done'" class="meta">Confirmed. Repeat the action.</span>
        <span v-if="passkey === 'failed'" class="meta">Confirmation failed.</span>
      </div>
      <div v-if="error.code === 'spare_key_required' || error.code === 'passkey_none'"><RouterLink to="/access/keys" class="btn btn-sm">My keys</RouterLink></div>
      <div v-if="needsSignIn">
        <button type="button" class="btn btn-sm" @click="session.reauthenticate(route.fullPath)">Sign in again</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.detail {
  color: var(--text-2);
}
.meta {
  font-size: var(--text-xs);
  color: var(--text-2);
}
.meta code {
  font-family: var(--font-mono);
}
</style>
