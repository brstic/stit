<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'
import { ADMIN_ROLES, api, AUDIT_ROLES, session } from '@/auth/session'
import { setTheme, theme, type Theme } from '@/composables/ui'
import { useLoad } from '@/composables/useLoad'
import { fmtDateTime, initials } from '@/lib/format'
import { roleDuty, roleLabel } from '@/lib/labels'
import Icon from './Icon.vue'
import type { IconName } from './icons'
import Logo from './Logo.vue'

interface NavItem {
  to: string
  label: string
  icon: IconName
  roles?: string[]
  exact?: boolean
  badge?: () => number | undefined
}

const route = useRoute()
const router = useRouter()
const me = computed(() => session.state.me)
const isAdmin = computed(() => session.hasRole(...ADMIN_ROLES))

// Only the count of open incidents, for the navigation; pages load their own data.
const overview = useLoad(() => api.overview(), { poll: 30_000, immediate: isAdmin.value })

const groups: { label: string; items: NavItem[] }[] = [
  {
    label: 'Pregled',
    items: [
      { to: '/', label: 'Početna', icon: 'home', roles: ADMIN_ROLES, exact: true },
      { to: '/kompromitacija', label: 'Pregled kompromitacije', icon: 'target', roles: ADMIN_ROLES },
    ],
  },
  {
    label: 'Zaštita',
    items: [
      { to: '/servisi', label: 'Servisi', icon: 'layers', roles: ADMIN_ROLES },
      { to: '/politike', label: 'Politike i objave', icon: 'doc', roles: ADMIN_ROLES },
      { to: '/instance', label: 'Instance', icon: 'server', roles: ADMIN_ROLES },
    ],
  },
  {
    label: 'Pristup',
    items: [{ to: '/pristup', label: 'Sesije i ovlašćenja', icon: 'key' }],
  },
  {
    label: 'Odgovor',
    items: [
      { to: '/incidenti', label: 'Centar za incidente', icon: 'incident', roles: ADMIN_ROLES, badge: () => overview.data.value?.openIncidents || undefined },
      { to: '/revizija', label: 'Revizioni trag', icon: 'list', roles: AUDIT_ROLES },
    ],
  },
  {
    label: 'Uvođenje',
    items: [{ to: '/uvodjenje', label: 'Čarobnjak za uvođenje', icon: 'steps', roles: ADMIN_ROLES }],
  },
]
const visible = computed(() =>
  groups.map((g) => ({ ...g, items: g.items.filter((i) => !i.roles || session.hasRole(...i.roles)) })).filter((g) => g.items.length > 0),
)
const isCurrent = (i: NavItem) => (i.exact ? route.path === i.to : route.path === i.to || route.path.startsWith(i.to + '/'))

const drawer = ref(false)
watch(() => route.fullPath, () => (drawer.value = false))

const menu = ref(false)
const menuEl = ref<HTMLElement>()
function onDocClick(e: MouseEvent) {
  if (menu.value && menuEl.value && !menuEl.value.contains(e.target as Node)) menu.value = false
}
function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') {
    menu.value = false
    drawer.value = false
  }
}
onMounted(() => {
  document.addEventListener('mousedown', onDocClick)
  document.addEventListener('keydown', onKey)
})
onBeforeUnmount(() => {
  document.removeEventListener('mousedown', onDocClick)
  document.removeEventListener('keydown', onKey)
})

const themes: { value: Theme; label: string; icon: IconName }[] = [
  { value: 'system', label: 'Sistem', icon: 'monitor' },
  { value: 'light', label: 'Svetla', icon: 'sun' },
  { value: 'dark', label: 'Tamna', icon: 'moon' },
]

function signOut() {
  session.signOut()
  void router.replace('/prijava')
}
</script>

<template>
  <div class="shell">
    <a class="skip-link" href="#sadrzaj">Preskoči na sadržaj</a>

    <div v-if="drawer" class="scrim" @click="drawer = false" />
    <aside class="sidebar" :class="{ 'is-open': drawer }">
      <RouterLink to="/" class="brand" aria-label="STIT — početna"><Logo :size="30" wordmark /></RouterLink>
      <nav class="nav" aria-label="Glavna navigacija">
        <div v-for="g in visible" :key="g.label" class="nav-group">
          <div class="nav-label">{{ g.label }}</div>
          <RouterLink v-for="i in g.items" :key="i.to" :to="i.to" class="nav-link" :class="{ 'is-current': isCurrent(i) }" :aria-current="isCurrent(i) ? 'page' : undefined">
            <Icon :name="i.icon" />
            <span class="grow">{{ i.label }}</span>
            <span v-if="i.badge?.()" class="nav-badge" :aria-label="`${i.badge()} otvoreno`">{{ i.badge() }}</span>
          </RouterLink>
        </div>
      </nav>
      <div v-if="me" class="side-foot">
        <div class="ctx">
          <span class="ctx-label">Organizacija</span>
          <span class="ctx-value">{{ me.tenant }}</span>
        </div>
        <div class="ctx">
          <span class="ctx-label">Okruženje</span>
          <span class="ctx-value">{{ session.state.environment }}</span>
        </div>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <button type="button" class="btn btn-ghost btn-icon menu-btn" aria-label="Otvori navigaciju" :aria-expanded="drawer" @click="drawer = !drawer"><Icon name="menu" /></button>
        <span v-if="session.isDemo.value" class="tag demo-tag" title="Podaci dolaze iz lokalnog demo servera">Demo okruženje</span>
        <span class="grow" />
        <div v-if="me" ref="menuEl" class="user">
          <button type="button" class="user-btn" aria-haspopup="true" :aria-expanded="menu" @click="menu = !menu">
            <span class="avatar">{{ initials(me.name || me.subject) }}</span>
            <span class="user-text">
              <span class="user-name">{{ me.name || me.subject }}</span>
              <span class="user-role">{{ (me.stitRoles ?? []).map(roleLabel).join(', ') || 'Bez administrativne uloge' }}</span>
            </span>
            <Icon name="chevron-down" />
          </button>
          <div v-if="menu" class="user-menu" role="dialog" aria-label="Nalog">
            <div class="menu-section">
              <div class="menu-name">{{ me.name || me.subject }}</div>
              <div class="muted small">{{ me.subject }} · {{ me.tenant }}</div>
            </div>
            <div class="menu-section stack stack-sm">
              <div v-for="r in me.stitRoles ?? []" :key="r">
                <div class="menu-role">{{ roleLabel(r) }}</div>
                <div class="muted small">{{ roleDuty[r] }}</div>
              </div>
              <div v-if="!(me.stitRoles ?? []).length" class="muted small">Nalog nema administrativnu ulogu.</div>
            </div>
            <dl class="menu-section kv">
              <dt>Prijava</dt>
              <dd>{{ fmtDateTime(me.authTime) }}</dd>
              <dt>Način</dt>
              <dd>{{ me.strongAuth ? 'Otporan na phishing (passkey / hardverski ključ)' : 'Bez hardverskog ključa' }}</dd>
            </dl>
            <div class="menu-section">
              <div class="label" id="theme-label">Tema</div>
              <div class="seg theme-seg" role="group" aria-labelledby="theme-label">
                <button v-for="t in themes" :key="t.value" type="button" :aria-pressed="theme === t.value" @click="setTheme(t.value)">
                  <Icon :name="t.icon" />{{ t.label }}
                </button>
              </div>
            </div>
            <div class="menu-section">
              <button type="button" class="btn btn-sm signout" @click="signOut"><Icon name="logout" />Odjavi se</button>
            </div>
          </div>
        </div>
      </header>
      <main id="sadrzaj" tabindex="-1">
        <RouterView />
      </main>
    </div>
  </div>
</template>

<style scoped>
.shell {
  display: grid;
  grid-template-columns: var(--sidebar-w) minmax(0, 1fr);
  min-height: 100vh;
}
.sidebar {
  position: sticky;
  top: 0;
  height: 100vh;
  display: flex;
  flex-direction: column;
  background: var(--surface);
  border-right: 1px solid var(--border);
  z-index: 40;
}
.brand {
  display: flex;
  align-items: center;
  height: 64px;
  padding: 0 var(--s5);
  flex: none;
}
.nav {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: var(--s2) var(--s3) var(--s4);
  display: flex;
  flex-direction: column;
  gap: var(--s5);
}
.nav-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nav-label {
  padding: 0 var(--s3) 6px;
  font-size: 0.6875rem;
  font-weight: 600;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--text-3);
}
.nav-link {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 36px;
  padding: 0 var(--s3);
  border-radius: var(--radius-md);
  color: var(--text-2);
  font-weight: 500;
  font-size: var(--text-md);
  text-decoration: none;
}
.nav-link .icon {
  width: 18px;
  height: 18px;
  flex: none;
  color: var(--text-3);
}
.nav-link:hover {
  background: var(--surface-3);
  color: var(--text);
  text-decoration: none;
}
.nav-link.is-current {
  background: var(--brand-weak);
  color: var(--brand-text);
  font-weight: 600;
}
.nav-link.is-current .icon {
  color: var(--brand);
}
.nav-badge {
  min-width: 20px;
  height: 20px;
  padding: 0 6px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  background: var(--danger-solid);
  color: #fff;
  font-size: 0.6875rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}
.side-foot {
  flex: none;
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--s3);
  padding: var(--s4) var(--s5);
  border-top: 1px solid var(--border);
}
.ctx {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.ctx-label {
  font-size: 0.6875rem;
  color: var(--text-3);
}
.ctx-value {
  font-size: var(--text-sm);
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.main-col {
  min-width: 0;
  display: flex;
  flex-direction: column;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: var(--s3);
  height: 64px;
  padding: 0 var(--s8);
  background: color-mix(in srgb, var(--bg) 88%, transparent);
  backdrop-filter: saturate(1.4) blur(10px);
  border-bottom: 1px solid var(--border);
}
main {
  flex: 1 1 auto;
  outline: none;
}
.menu-btn {
  display: none;
}
.demo-tag {
  color: var(--text-2);
}
.user {
  position: relative;
}
.user-btn {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 5px 8px 5px 5px;
  border: 1px solid transparent;
  border-radius: var(--radius-md);
  background: transparent;
  text-align: left;
}
.user-btn:hover,
.user-btn[aria-expanded='true'] {
  background: var(--surface);
  border-color: var(--border);
}
.user-btn .icon {
  color: var(--text-3);
  width: 14px;
  height: 14px;
}
.user-text {
  display: flex;
  flex-direction: column;
  line-height: 1.25;
}
.user-name {
  font-weight: 600;
  font-size: var(--text-sm);
}
.user-role {
  font-size: var(--text-xs);
  color: var(--text-3);
}
.user-menu {
  position: absolute;
  right: 0;
  top: calc(100% + 6px);
  width: 320px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-lg);
  overflow: hidden;
}
.menu-section {
  padding: var(--s3) var(--s4);
}
.menu-section + .menu-section {
  border-top: 1px solid var(--border);
}
.menu-name {
  font-weight: 600;
}
.menu-role {
  font-size: var(--text-sm);
  font-weight: 600;
}
.theme-seg {
  display: flex;
  margin-top: 6px;
}
.theme-seg button {
  flex: 1;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
}
.theme-seg .icon {
  width: 14px;
  height: 14px;
}
.signout {
  width: 100%;
}
.scrim {
  display: none;
}

@media (max-width: 1023px) {
  .shell {
    grid-template-columns: minmax(0, 1fr);
  }
  .sidebar {
    position: fixed;
    left: 0;
    width: min(var(--sidebar-w), 86vw);
    transform: translateX(-100%);
    transition: transform 0.18s ease;
    box-shadow: var(--shadow-lg);
    visibility: hidden;
  }
  .sidebar.is-open {
    transform: none;
    visibility: visible;
  }
  .scrim {
    display: block;
    position: fixed;
    inset: 0;
    background: var(--overlay);
    z-index: 35;
  }
  .menu-btn {
    display: inline-flex;
  }
  .topbar {
    padding: 0 var(--s4);
  }
}
@media (max-width: 640px) {
  .user-text {
    display: none;
  }
}
</style>
