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
  no_pending_signin: 'Ova prijava nije započeta u ovom prozoru ili je već iskorišćena.',
  state_mismatch: 'Odgovor provajdera identiteta ne odgovara zahtevu koji je ovaj prozor poslao.',
  provider_refused: 'Provajder identiteta je odbio prijavu.',
  code_rejected: 'Provajder identiteta nije prihvatio kôd prijave.',
  token_invalid: 'Provajder identiteta je vratio token koji ne pripada ovoj prijavi.',
  discovery_failed: 'Provajder identiteta nije dostupan.',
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
    else problem.value = messages[e instanceof Error ? e.message : ''] ?? 'Prijava nije uspela.'
  }
})
</script>

<template>
  <div class="callback">
    <Logo :size="40" />
    <div v-if="!problem" class="row" role="status"><span class="spinner" /> Završavanje prijave…</div>
    <div v-else class="stack">
      <div class="callout is-danger" role="alert">
        <Icon name="alert" />
        <div><strong>Prijava nije završena.</strong> {{ problem }}</div>
      </div>
      <RouterLink to="/prijava" class="btn btn-primary">Nazad na prijavu</RouterLink>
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
