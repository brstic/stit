import { computed, ref, shallowRef } from 'vue'
import type { ApiError } from '@/api/client'
import type { CreatedRevision, PolicyIssue, Revision, Simulation, ValidationResult } from '@/api/types'
import { api, session } from '@/auth/session'
import { asApiError, useAction } from './useLoad'

/**
 * The working copy of a policy on its way to a proposal: the text, the draft
 * the control plane keeps for the environment, and the results of validating
 * and simulating exactly that text. A result is "current" only while the text
 * it was computed for has not changed.
 */
export function usePolicyDraft() {
  const environment = session.state.environment
  const source = ref('')
  const summary = ref('')
  const stable = shallowRef<Revision | null>(null)
  const draftVersion = ref<number | 'create'>('create')
  const draftBy = ref('')
  const savedSource = ref<string | null>(null)
  const loading = ref(true)
  const loadError = ref<ApiError | null>(null)

  const validation = shallowRef<ValidationResult | null>(null)
  const validatedSource = ref<string | null>(null)
  const simulation = shallowRef<Simulation | null>(null)
  const simulatedSource = ref<string | null>(null)
  const proposed = shallowRef<CreatedRevision | null>(null)
  const proposedSource = ref<string | null>(null)

  const validating = useAction()
  const simulating = useAction()
  const saving = useAction()
  const proposing = useAction()

  const validationCurrent = computed(() => validation.value !== null && validatedSource.value === source.value)
  const simulationCurrent = computed(() => simulation.value !== null && simulatedSource.value === source.value)
  const proposalCurrent = computed(() => proposed.value !== null && proposedSource.value === source.value)
  const changedFromStable = computed(() => stable.value !== null && (stable.value.source ?? '') !== source.value)
  const unsaved = computed(() => source.value !== (savedSource.value ?? stable.value?.source ?? ''))
  /** Issues the control plane attached to a refused proposal. */
  const proposalIssues = computed<PolicyIssue[]>(() => {
    const issues = proposing.error.value?.extra.issues
    return Array.isArray(issues) ? (issues as PolicyIssue[]) : []
  })

  async function load() {
    loading.value = true
    loadError.value = null
    try {
      const releases = await api.releases()
      stable.value = releases.rollout.stable ? await api.revision(releases.rollout.stable.number) : null
      try {
        const d = await api.draft(environment)
        draftVersion.value = d.version ?? d.data.version
        draftBy.value = d.data.updatedBy
        savedSource.value = d.data.source
        source.value = d.data.source
      } catch (e) {
        const err = asApiError(e)
        if (err.status !== 404) throw err
        draftVersion.value = 'create'
        savedSource.value = null
        source.value = stable.value?.source ?? ''
      }
    } catch (e) {
      loadError.value = asApiError(e)
    } finally {
      loading.value = false
    }
  }

  function resetToStable() {
    source.value = stable.value?.source ?? ''
  }

  async function save(): Promise<boolean> {
    const text = source.value
    const r = await saving.run(() => api.saveDraft(environment, text, draftVersion.value))
    if (!r) return false
    draftVersion.value = r.version ?? r.data.version
    draftBy.value = session.state.me?.subject ?? ''
    savedSource.value = text
    return true
  }

  async function validate(): Promise<ValidationResult | undefined> {
    const text = source.value
    const r = await validating.run(() => api.validate(text))
    if (r) {
      validation.value = r
      validatedSource.value = text
    }
    return r
  }

  async function simulate(): Promise<Simulation | undefined> {
    const text = source.value
    const r = await simulating.run(() => api.simulate({ source: text }))
    if (r) {
      simulation.value = r
      simulatedSource.value = text
    }
    return r
  }

  async function propose(): Promise<CreatedRevision | undefined> {
    const text = source.value
    const r = await proposing.run(() => api.propose(text, summary.value.trim()))
    if (r) {
      proposed.value = r
      proposedSource.value = text
    }
    return r
  }

  return {
    environment,
    source,
    summary,
    stable,
    draftVersion,
    draftBy,
    loading,
    loadError,
    validation,
    simulation,
    proposed,
    validating,
    simulating,
    saving,
    proposing,
    validationCurrent,
    simulationCurrent,
    proposalCurrent,
    changedFromStable,
    unsaved,
    proposalIssues,
    load,
    resetToStable,
    save,
    validate,
    simulate,
    propose,
  }
}

export type PolicyDraft = ReturnType<typeof usePolicyDraft>
