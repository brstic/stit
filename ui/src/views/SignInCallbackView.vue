<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ApiError } from '@/api/client'
import { session } from '@/auth/session'
import Icon from '@/components/Icon.vue'
import Logo from '@/components/Logo.vue'
import { errorText } from '@/lib/labels'

// The identity provider returns here with a one-time code.
const router = useRouter()
const problem = ref('')

const messages: Record<string, string> = {
  no_pending_signin: 'This sign-in was not started in this window or has already been used.',
  state_mismatch: 'The identity provider’s response does not match the request this window sent.',
  provider_refused: 'The identity provider refused the sign-in.',
  code_rejected: 'The identity provider did not accept the sign-in code.',
  token_invalid: 'The identity provider returned a token that does not belong to this sign-in.',
  discovery_failed: 'The identity provider is unavailable.',
}

onMounted(async () => {
  const params = new URLSearchParams(location.search)
  // The code is single use: take it out of the address bar and the history.
  history.replaceState(null, '', location.pathname)
  try {
    const returnTo = await session.finishSignIn(params)
    await router.replace(returnTo)
  } catch (e) {
    if (e instanceof ApiError) problem.value = errorText(e.code, e.message)
    else problem.value = messages[e instanceof Error ? e.message : ''] ?? 'Sign-in failed.'
  }
})
</script>

<template>
  <div class="callback">
    <Logo :size="40" />
    <div v-if="!problem" class="row" role="status"><span class="spinner" /> Completing sign-in…</div>
    <div v-else class="stack">
      <div class="callout is-danger" role="alert">
        <Icon name="alert" />
        <div><strong>Sign-in was not completed.</strong> {{ problem }}</div>
      </div>
      <RouterLink to="/sign-in" class="btn btn-primary">Back to sign-in</RouterLink>
    </div>
  </div>
</template>

<style scoped>
.callback {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--s6);
  padding: var(--s6);
  color: var(--text-2);
}
.stack {
  width: min(460px, 100%);
}
</style>
