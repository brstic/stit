import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { ADMIN_ROLES, session } from '@/auth/session'

declare module 'vue-router' {
  interface RouteMeta {
    /** `false` for the pages that are shown without a session. */
    auth?: boolean
    title?: string
  }
}

const routes: RouteRecordRaw[] = [
  { path: '/prijava', component: () => import('@/views/SignInView.vue'), meta: { auth: false, title: 'Prijava' } },
  { path: '/prijava/povratak', component: () => import('@/views/SignInCallbackView.vue'), meta: { auth: false, title: 'Prijava' } },
  {
    path: '/',
    component: () => import('@/components/AppShell.vue'),
    children: [
      { path: '', component: () => import('@/views/HomeView.vue'), meta: { title: 'Početna' } },
      { path: 'kompromitacija/:service?', component: () => import('@/views/ExposureView.vue'), meta: { title: 'Pregled kompromitacije' } },
      { path: 'servisi', component: () => import('@/views/ServicesView.vue'), meta: { title: 'Servisi' } },
      { path: 'politike', component: () => import('@/views/PoliciesView.vue'), meta: { title: 'Politike i objave' } },
      { path: 'politike/nova', component: () => import('@/views/PolicyNewView.vue'), meta: { title: 'Nova revizija' } },
      { path: 'politike/:number(\\d+)', component: () => import('@/views/PolicyDetailView.vue'), meta: { title: 'Revizija politike' } },
      { path: 'objave/:id', component: () => import('@/views/ReleaseView.vue'), meta: { title: 'Objava' } },
      {
        path: 'pristup',
        component: () => import('@/views/AccessView.vue'),
        redirect: '/pristup/sesije',
        children: [
          { path: 'sesije', component: () => import('@/views/access/SessionsTab.vue'), meta: { title: 'Sesije' } },
          { path: 'hitni', component: () => import('@/views/access/BreakGlassTab.vue'), meta: { title: 'Hitni pristup' } },
          { path: 'zadaci', component: () => import('@/views/access/DelegationsTab.vue'), meta: { title: 'AI zadaci' } },
          { path: 'odobrenja', component: () => import('@/views/access/ApprovalsTab.vue'), meta: { title: 'Odobrenja operacija' } },
        ],
      },
      { path: 'incidenti', component: () => import('@/views/IncidentsView.vue'), meta: { title: 'Centar za incidente' } },
      { path: 'incidenti/:id', component: () => import('@/views/IncidentDetailView.vue'), meta: { title: 'Incident' } },
      { path: 'revizija', component: () => import('@/views/AuditView.vue'), meta: { title: 'Revizioni trag' } },
      { path: 'instance', component: () => import('@/views/InstancesView.vue'), meta: { title: 'Instance' } },
      { path: 'uvodjenje', component: () => import('@/views/OnboardingView.vue'), meta: { title: 'Čarobnjak za uvođenje' } },
      { path: ':rest(.*)*', component: () => import('@/views/NotFoundView.vue'), meta: { title: 'Stranica ne postoji' } },
    ],
  },
]

export const router = createRouter({
  history: createWebHistory(),
  routes,
  scrollBehavior: (to, from, saved) => saved ?? (to.path === from.path ? undefined : { top: 0 }),
})

let ready: Promise<void> | undefined

router.beforeEach(async (to) => {
  ready ??= session.init()
  await ready
  if (to.meta.auth === false) return true
  if (!session.isSignedIn.value) {
    return { path: '/prijava', query: to.fullPath !== '/' ? { nazad: to.fullPath } : {} }
  }
  // An account with no administrative role has one place to be.
  if (to.path === '/' && !session.hasRole(...ADMIN_ROLES)) return '/pristup/hitni'
  return true
})

router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} · STIT` : 'STIT konzola'
})
