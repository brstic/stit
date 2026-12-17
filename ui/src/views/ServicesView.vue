<script setup lang="ts">
import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { api } from '@/auth/session'
import CoverageChecks from '@/components/CoverageChecks.vue'
import DataState from '@/components/DataState.vue'
import Icon from '@/components/Icon.vue'
import LevelBadge from '@/components/LevelBadge.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { useLoad } from '@/composables/useLoad'
import { count } from '@/lib/format'
import { classificationLabel, exposureLabel, severityLabel, severityTone } from '@/lib/labels'

const services = useLoad(() => api.services(), { poll: 30_000 })
const query = ref('')
const site = ref('')
const open = ref<string | null>(null)

const all = computed(() => services.data.value?.services ?? [])
const sites = computed(() => [...new Set(all.value.map((s) => s.site))].sort())
const shown = computed(() => {
  const q = query.value.trim().toLowerCase()
  return all.value.filter((s) => (!site.value || s.site === site.value) && (!q || s.name.toLowerCase().includes(q) || s.owner.toLowerCase().includes(q)))
})
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Servisi</h1>
        <p class="lead">Svaki servis iz aktivne politike, sa nivoom koji dokazi trenutno podržavaju i proverama iza njega.</p>
      </div>
      <span v-if="services.data.value?.revision" class="muted small">Prema reviziji #{{ services.data.value.revision }}</span>
    </header>

    <section class="card">
      <div class="toolbar">
        <label class="search">
          <span class="sr-only">Pretraga servisa</span>
          <Icon name="search" />
          <input v-model="query" class="input" type="search" placeholder="Naziv ili vlasnik" autocomplete="off" />
        </label>
        <label v-if="sites.length > 1" class="row row-tight">
          <span class="label">Lokacija</span>
          <select v-model="site" class="select select-sm site">
            <option value="">Sve</option>
            <option v-for="s in sites" :key="s" :value="s">{{ s }}</option>
          </select>
        </label>
        <span class="grow" />
        <span class="muted small">{{ count(shown.length, 'servis', 'servisa', 'servisa') }}</span>
      </div>
      <DataState :loading="services.loading.value" :error="services.error.value" :empty="shown.length === 0" icon="layers" :empty-title="all.length ? 'Nijedan servis ne odgovara pretrazi' : 'Nijedan servis nije opisan'" :empty-text="all.length ? '' : 'Aktivna politika ne sadrži nijedan servis.'" @retry="services.reload()">
        <div class="table-wrap">
          <table class="table">
            <thead>
              <tr>
                <th>Servis</th>
                <th>Pristup</th>
                <th>Nivo pokrivenosti</th>
                <th>Najgori potvrđen ishod</th>
                <th class="right">Nepoznato</th>
                <th class="right">Nalazi</th>
                <th><span class="sr-only">Radnje</span></th>
              </tr>
            </thead>
            <tbody>
              <template v-for="s in shown" :key="s.name">
                <tr :class="{ 'is-selected': open === s.name }">
                  <td class="res">
                    <div class="row row-tight">
                      <span class="cell-main">{{ s.name }}</span>
                      <span v-if="s.critical" class="tag">Kritičan</span>
                      <span v-if="s.frozen" class="tag is-danger">Zamrznut</span>
                    </div>
                    <div class="cell-sub">{{ s.owner }} · {{ s.site }}</div>
                  </td>
                  <td class="nowrap">
                    <div>{{ exposureLabel(s.exposure) }}<template v-if="s.protocol"> · {{ s.protocol }}</template></div>
                    <div class="cell-sub">{{ classificationLabel(s.classification) }}<template v-if="s.workload"> · proces {{ s.workload }}</template></div>
                  </td>
                  <td>
                    <LevelBadge :level="s.coverage.level" :name="s.coverage.name" />
                    <div class="cell-sub">Preostaje: {{ s.coverage.residual }}</div>
                  </td>
                  <td class="worst">
                    <StatusBadge v-if="s.worstSeverity" :tone="severityTone(s.worstSeverity)">{{ severityLabel(s.worstSeverity) }}</StatusBadge>
                    <div :class="{ muted: !s.worstSeverity }">{{ s.worst }}</div>
                  </td>
                  <td class="right">
                    <StatusBadge v-if="s.unknown" tone="unknown">{{ s.unknown }}</StatusBadge>
                    <span v-else class="muted">0</span>
                  </td>
                  <td class="right">
                    <StatusBadge v-if="s.findings" tone="danger">{{ s.findings }}</StatusBadge>
                    <span v-else class="muted">0</span>
                  </td>
                  <td class="actions">
                    <button type="button" class="btn btn-ghost btn-sm" :aria-expanded="open === s.name" @click="open = open === s.name ? null : s.name">
                      Provere<Icon :name="open === s.name ? 'chevron-down' : 'chevron-right'" />
                    </button>
                  </td>
                </tr>
                <tr v-if="open === s.name" class="expand">
                  <td colspan="7">
                    <div class="expand-grid">
                      <div class="card checks"><CoverageChecks :coverage="s.coverage" /></div>
                      <div class="stack">
                        <p class="small">Nivo {{ s.coverage.level }} je najviši za koji su sve provere potvrđene. Sve iznad toga ostaje otvoreno dok se ne pojavi dokaz.</p>
                        <RouterLink :to="`/kompromitacija/${encodeURIComponent(s.name)}`" class="btn btn-sm"><Icon name="target" />Pregled kompromitacije</RouterLink>
                      </div>
                    </div>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
      </DataState>
    </section>
  </div>
</template>

<style scoped>
.res .cell-main,
.res .cell-sub {
  white-space: nowrap;
}
.res .row {
  flex-wrap: wrap;
}
.toolbar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--s3) var(--s4);
  padding: var(--s3) var(--s5);
  border-bottom: 1px solid var(--border);
}
.search {
  position: relative;
  flex: 0 1 280px;
}
.search .icon {
  position: absolute;
  left: 10px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-3);
  pointer-events: none;
}
.search .input {
  padding-left: 32px;
}
.site {
  width: auto;
}
.worst {
  min-width: 220px;
}
.worst .badge {
  margin-bottom: 4px;
}
.expand-grid {
  display: grid;
  grid-template-columns: minmax(0, 2fr) minmax(220px, 1fr);
  gap: var(--s5);
  align-items: start;
}
.checks {
  box-shadow: none;
}
@media (max-width: 860px) {
  .expand-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
