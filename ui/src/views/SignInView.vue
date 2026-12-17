<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { session, type DemoUser } from '@/auth/session'
import DataState from '@/components/DataState.vue'
import Icon from '@/components/Icon.vue'
import Logo from '@/components/Logo.vue'
import { useLoad } from '@/composables/useLoad'
import { initials } from '@/lib/format'
import { roleDuty, roleLabel } from '@/lib/labels'

const route = useRoute()
const router = useRouter()
const returnTo = computed(() => {
  const v = route.query.nazad
  return typeof v === 'string' && v.startsWith('/') && !v.startsWith('//') ? v : '/'
})

if (session.isSignedIn.value) void router.replace(returnTo.value)

const demo = session.isDemo
const users = useLoad<DemoUser[]>(() => session.demoUsers(), { immediate: demo.value })
const starting = ref<string | null>(null)
const failed = ref(false)

async function signIn(hint?: string) {
  starting.value = hint ?? ''
  failed.value = false
  try {
    await session.beginSignIn(returnTo.value, hint)
  } catch {
    failed.value = true
    starting.value = null
  }
}

const ended: Record<string, string> = {
  expired: 'Sesija je istekla. Prijavite se ponovo da nastavite.',
  revoked: 'Pristup za ovaj nalog je opozvan. Ako je opoziv u međuvremenu povučen, prijavite se ponovo.',
  rejected: 'Prijava više nije važeća. Prijavite se ponovo.',
}
</script>

<template>
  <div class="signin">
    <main class="panel">
      <Logo :size="40" wordmark />
      <div class="stack stack-sm">
        <h1>Prijava u konzolu</h1>
        <p class="lead">Konzola pokazuje stanje zaštite, a svaku promenu vezuje za osobu, ulogu i uređaj.</p>
      </div>

      <div v-if="session.state.ended" class="callout is-warn" role="status">
        <Icon name="clock" />
        <div>{{ ended[session.state.ended] }}</div>
      </div>
      <div v-if="failed" class="callout is-danger" role="alert">
        <Icon name="alert" />
        <div><strong>Provajder identiteta nije dostupan.</strong> Prijava nije započeta; pokušajte ponovo.</div>
      </div>

      <div v-if="session.state.configError" class="callout is-danger" role="alert">
        <Icon name="alert" />
        <div><strong>Konzola nije učitala podešavanja prijave.</strong> Proverite da li je kontrolna ravan dostupna, pa osvežite stranicu.</div>
      </div>

      <template v-else-if="demo">
        <div class="stack stack-sm">
          <div class="eyebrow">Demo okruženje</div>
          <p class="muted small">
            Izaberite nalog. Prijava ide kroz razvojni provajder identiteta istim tokom (OIDC, PKCE) kao u produkciji; razlika je samo u tome što nema lozinke.
          </p>
        </div>
        <DataState :loading="users.loading.value" :error="users.error.value" :empty="!users.data.value?.length" empty-title="Nema demo naloga" compact @retry="users.reload()">
          <ul class="users">
            <li v-for="u in users.data.value" :key="u.subject">
              <button type="button" class="user" :disabled="starting !== null" @click="signIn(u.subject)">
                <span class="avatar lg">{{ initials(u.name || u.subject) }}</span>
                <span class="grow user-text">
                  <span class="user-name">{{ u.name || u.subject }} <span class="muted">· {{ u.subject }}</span></span>
                  <span v-if="u.stitRoles.length" class="user-roles">{{ u.stitRoles.map(roleLabel).join(', ') }}</span>
                  <span v-else class="user-roles">{{ [...u.groups.map((g) => `grupa ${g}`), ...u.roles.map((r) => `uloga ${r}`)].join(', ') || 'bez grupa' }}</span>
                  <span v-if="u.stitRoles[0]" class="user-duty">{{ roleDuty[u.stitRoles[0]] }}</span>
                </span>
                <span v-if="starting === u.subject" class="spinner" />
                <Icon v-else name="arrow-right" />
              </button>
            </li>
          </ul>
        </DataState>
      </template>

      <template v-else>
        <button type="button" class="btn btn-primary big" :disabled="starting !== null" @click="signIn()">
          <span v-if="starting !== null" class="spinner" /><Icon v-else name="lock" />Prijavite se preko provajdera identiteta
        </button>
      </template>
    </main>
  </div>
</template>

<style scoped>
.signin {
  min-height: 100vh;
  display: grid;
  place-items: start center;
  padding: clamp(24px, 8vh, 96px) var(--s4) var(--s10);
}
.panel {
  width: min(560px, 100%);
  display: flex;
  flex-direction: column;
  gap: var(--s6);
  padding: var(--s8);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  box-shadow: var(--shadow-md);
}
h1 {
  font-size: var(--text-2xl);
}
.lead {
  color: var(--text-2);
}
.users {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  overflow: hidden;
}
.users li + li {
  border-top: 1px solid var(--border);
}
.user {
  width: 100%;
  display: flex;
  align-items: center;
  gap: var(--s3);
  padding: var(--s3) var(--s4);
  border: 0;
  background: var(--surface);
  text-align: left;
}
.user:hover:not(:disabled) {
  background: var(--surface-2);
}
.user:focus-visible {
  outline-offset: -2px;
}
.user > .icon {
  color: var(--text-3);
}
.user-text {
  display: flex;
  flex-direction: column;
  line-height: 1.35;
}
.user-name {
  font-weight: 600;
}
.user-name .muted {
  font-weight: 400;
}
.user-roles {
  font-size: var(--text-sm);
  color: var(--brand-text);
  font-weight: 550;
}
.user-duty {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.big {
  height: 44px;
}
@media (max-width: 560px) {
  .panel {
    padding: var(--s5);
  }
}
</style>
