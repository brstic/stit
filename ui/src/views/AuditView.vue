<script setup lang="ts">
import { useRoute } from 'vue-router'
import AuditExplorer from '@/components/AuditExplorer.vue'
import ChainStatus from '@/components/ChainStatus.vue'

const route = useRoute()
const outcome = route.query.outcome === 'deny' || route.query.outcome === 'ok' ? route.query.outcome : undefined
const actor = typeof route.query.actor === 'string' ? route.query.actor : undefined
const resource = typeof route.query.resource === 'string' ? route.query.resource : undefined
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Audit trail</h1>
        <p class="lead">Every decision and every administrative change, in a sequence where each record carries the hash of the one before it.</p>
      </div>
    </header>

    <ChainStatus wide />
    <section class="card">
      <AuditExplorer :initial="{ outcome, actor, resource }" />
    </section>
  </div>
</template>
