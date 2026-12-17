<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import type { ApiError } from '@/api/client'
import { session } from '@/auth/session'
import { errorText } from '@/lib/labels'
import Icon from './Icon.vue'

// A refused or failed change, next to the form that asked for it. The code
// and the request id are shown so that the refusal can be found in the trail.
const props = defineProps<{ error: ApiError | null }>()
const route = useRoute()
const text = computed(() => (props.error ? errorText(props.error.code, props.error.message) : ''))
const needsSignIn = computed(() => props.error?.code === 'fresh_authentication_required')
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
        <span v-if="error.requestId">zahtev <code>{{ error.requestId }}</code></span>
        <span v-if="error.retryAfter !== undefined">pokušajte ponovo za {{ error.retryAfter }} s</span>
      </div>
      <div v-if="needsSignIn">
        <button type="button" class="btn btn-sm" @click="session.reauthenticate(route.fullPath)">Prijavite se ponovo</button>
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
