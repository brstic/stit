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
  { path: '/sign-in', component: () => import('@/views/SignInView.vue'), meta: { auth: false, title: 'Sign in' } },
  { path: '/sign-in/callback', component: () => import('@/views/SignInCallbackView.vue'), meta: { auth: false, title: 'Sign in' } },
  {
    path: '/',
    component: () => import('@/components/AppShell.vue'),
    children: [
      { path: '', component: () => import('@/views/HomeView.vue'), meta: { title: 'Home' } },
      { path: 'exposure/:service?', component: () => import('@/views/ExposureView.vue'), meta: { title: 'Compromise exposure' } },
      { path: 'services', component: () => import('@/views/ServicesView.vue'), meta: { title: 'Services' } },
      { path: 'policies', component: () => import('@/views/PoliciesView.vue'), meta: { title: 'Policies and releases' } },
      { path: 'policies/new', component: () => import('@/views/PolicyNewView.vue'), meta: { title: 'New revision' } },
      { path: 'policies/:number(\\d+)', component: () => import('@/views/PolicyDetailView.vue'), meta: { title: 'Policy revision' } },
      { path: 'releases/:id', component: () => import('@/views/ReleaseView.vue'), meta: { title: 'Release' } },
      {
        path: 'access',
        component: () => import('@/views/AccessView.vue'),
        redirect: '/access/sessions',
        children: [
          { path: 'sessions', component: () => import('@/views/access/SessionsTab.vue'), meta: { title: 'Sessions' } },
          { path: 'break-glass', component: () => import('@/views/access/BreakGlassTab.vue'), meta: { title: 'Break-glass access' } },
          { path: 'tasks', component: () => import('@/views/access/DelegationsTab.vue'), meta: { title: 'AI tasks' } },
          { path: 'keys', component: () => import('@/views/access/KeysTab.vue'), meta: { title: 'My keys' } },
          { path: 'approvals', component: () => import('@/views/access/ApprovalsTab.vue'), meta: { title: 'Operation approvals' } },
        ],
      },
      { path: 'incidents', component: () => import('@/views/IncidentsView.vue'), meta: { title: 'Incident center' } },
      { path: 'incidents/:id', component: () => import('@/views/IncidentDetailView.vue'), meta: { title: 'Incident' } },
      { path: 'audit', component: () => import('@/views/AuditView.vue'), meta: { title: 'Audit trail' } },
      { path: 'instances', component: () => import('@/views/InstancesView.vue'), meta: { title: 'Instances' } },
      { path: 'onboarding', component: () => import('@/views/OnboardingView.vue'), meta: { title: 'Onboarding wizard' } },
      { path: ':rest(.*)*', component: () => import('@/views/NotFoundView.vue'), meta: { title: 'Page not found' } },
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
    return { path: '/sign-in', query: to.fullPath !== '/' ? { back: to.fullPath } : {} }
  }
  // An account with no administrative role has one place to be.
  if (to.path === '/' && !session.hasRole(...ADMIN_ROLES)) return '/access/break-glass'
  return true
})

router.afterEach((to) => {
  document.title = to.meta.title ? `${to.meta.title} · STIT` : 'STIT console'
})
