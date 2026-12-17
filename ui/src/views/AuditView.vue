<script setup lang="ts">
import { useRoute } from 'vue-router'
import AuditExplorer from '@/components/AuditExplorer.vue'
import ChainStatus from '@/components/ChainStatus.vue'

const route = useRoute()
const outcome = route.query.ishod === 'deny' || route.query.ishod === 'ok' ? route.query.ishod : undefined
const actor = typeof route.query.ko === 'string' ? route.query.ko : undefined
const resource = typeof route.query.resurs === 'string' ? route.query.resurs : undefined
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Revizioni trag</h1>
        <p class="lead">Svaka odluka i svaka administrativna promena, u nizu u kojem svaki zapis nosi hash prethodnog.</p>
      </div>
    </header>

    <ChainStatus wide />
    <section class="card">
      <AuditExplorer :initial="{ outcome, actor, resource }" />
    </section>
  </div>
</template>
