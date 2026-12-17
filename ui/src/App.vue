<script setup lang="ts">
import { watch } from 'vue'
import { RouterView, useRoute, useRouter } from 'vue-router'
import { session } from '@/auth/session'
import ToastHost from '@/components/ToastHost.vue'

const route = useRoute()
const router = useRouter()

// When the session ends under an open page (expiry, revocation), leave for
// the sign-in screen and come back to the same place afterwards.
watch(
  () => session.state.token,
  (token) => {
    if (!token && route.meta.auth !== false && session.state.ready) {
      void router.replace({ path: '/prijava', query: route.fullPath !== '/' ? { nazad: route.fullPath } : {} })
    }
  },
)
</script>

<template>
  <RouterView />
  <ToastHost />
</template>
