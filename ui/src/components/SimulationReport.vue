<script setup lang="ts">
import { computed } from 'vue'
import type { SimulationReport } from '@/api/types'
import { count, fmtDateTime, fmtNumber } from '@/lib/format'
import { simOutcomeLabel } from '@/lib/labels'
import Icon from './Icon.vue'

// The result of replaying recorded decisions against a candidate policy.
const props = defineProps<{ report: SimulationReport }>()
const changes = computed(() => props.report.changes ?? [])
const added = computed(() => props.report.rights.added ?? [])
const removed = computed(() => props.report.rights.removed ?? [])
const blind = computed(() => props.report.blindSpots ?? [])
const breaks = computed(() => props.report.breaksManagement ?? [])
</script>

<template>
  <div class="stack">
    <div v-if="breaks.length" class="callout is-danger" role="alert">
      <Icon name="alert" />
      <div>
        <strong>Kandidat prekida upravljački pristup.</strong> Objava bi bila odbijena:
        <ul class="bullets">
          <li v-for="b in breaks" :key="b">{{ b }}</li>
        </ul>
      </div>
    </div>

    <div class="sim-stats">
      <div>
        <span class="n">{{ fmtNumber(report.samples) }}</span>
        <span class="l">zabeleženih odluka</span>
      </div>
      <div>
        <span class="n">{{ fmtNumber(report.unchanged) }}</span>
        <span class="l">bez promene</span>
      </div>
      <div :class="{ warn: report.newDenials > 0 }">
        <span class="n">{{ fmtNumber(report.newDenials) }}</span>
        <span class="l">novih odbijanja</span>
      </div>
      <div :class="{ danger: report.newAllows > 0 }">
        <span class="n">{{ fmtNumber(report.newAllows) }}</span>
        <span class="l">novih dozvola</span>
      </div>
    </div>
    <p v-if="report.samples > 0 && report.from" class="muted small">Uzorak: odluke od {{ fmtDateTime(report.from) }} do {{ fmtDateTime(report.to) }}.</p>
    <p v-else-if="report.samples === 0" class="muted small">U izabranom periodu nema zabeleženih odluka; simulacija poredi samo prava dve politike.</p>

    <section v-if="changes.length" class="stack stack-sm">
      <h4>Odluke koje bi se promenile</h4>
      <div class="table-wrap bordered">
        <table class="table">
          <thead>
            <tr>
              <th>Subjekat</th>
              <th>Radnja</th>
              <th>Resurs</th>
              <th>Sada</th>
              <th>Sa kandidatom</th>
              <th class="right">Broj</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(c, i) in changes" :key="i">
              <td>{{ c.subject }}</td>
              <td>{{ c.action }}</td>
              <td>{{ c.resource }}</td>
              <td>{{ simOutcomeLabel(c.before) }}</td>
              <td>
                <strong>{{ simOutcomeLabel(c.after) }}</strong>
              </td>
              <td class="right">{{ c.count }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <div class="grid cols-2">
      <section class="stack stack-sm">
        <h4>Prava koja se dodaju <span class="muted">({{ added.length }})</span></h4>
        <ul v-if="added.length" class="rights">
          <li v-for="r in added" :key="r" class="is-add"><span aria-hidden="true">+</span>{{ r }}</li>
        </ul>
        <p v-else class="muted small">Kandidat ne dodaje nijedno pravo.</p>
      </section>
      <section class="stack stack-sm">
        <h4>Prava koja se uklanjaju <span class="muted">({{ removed.length }})</span></h4>
        <ul v-if="removed.length" class="rights">
          <li v-for="r in removed" :key="r" class="is-del"><span aria-hidden="true">−</span>{{ r }}</li>
        </ul>
        <p v-else class="muted small">Kandidat ne uklanja nijedno pravo.</p>
      </section>
    </div>

    <details v-if="blind.length" class="disclosure blind">
      <summary>{{ count(blind.length, 'slepa tačka', 'slepe tačke', 'slepih tačaka') }} — pravila za koja nema zabeleženih odluka</summary>
      <div class="callout is-unknown">
        <Icon name="help" />
        <ul class="bullets grow">
          <li v-for="b in blind" :key="b">{{ b }}</li>
        </ul>
      </div>
    </details>
  </div>
</template>

<style scoped>
h4 {
  font-size: var(--text-sm);
}
.sim-stats {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  overflow: hidden;
}
.sim-stats > div {
  display: flex;
  flex-direction: column;
  padding: var(--s3) var(--s4);
  background: var(--surface);
}
.sim-stats > div + div {
  border-left: 1px solid var(--border);
}
.n {
  font-size: var(--text-xl);
  font-weight: 650;
  font-variant-numeric: tabular-nums;
  letter-spacing: -0.02em;
}
.l {
  font-size: var(--text-xs);
  color: var(--text-2);
}
.warn .n {
  color: var(--warn);
}
.danger .n {
  color: var(--danger);
}
.rights {
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-family: var(--font-mono);
  font-size: 0.75rem;
}
.rights li {
  display: flex;
  gap: 8px;
  padding: 4px 8px;
  border-radius: var(--radius-sm);
  overflow-wrap: anywhere;
}
.rights .is-add {
  background: var(--diff-add-bg);
}
.rights .is-del {
  background: var(--diff-del-bg);
}
.bullets {
  list-style: disc;
  padding-left: 18px;
  margin-top: 4px;
  overflow-wrap: anywhere;
}
.blind .callout {
  margin-top: var(--s3);
}
@media (max-width: 640px) {
  .sim-stats {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
