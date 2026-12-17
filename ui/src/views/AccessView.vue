<script setup lang="ts">
import { RouterLink, RouterView } from 'vue-router'
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Sesije i ovlašćenja</h1>
        <p class="lead">Ko trenutno ima pristup, po kom pravilu i dokle — i kako se taj pristup prekida.</p>
      </div>
    </header>
    <nav class="tabs" aria-label="Pristup">
      <RouterLink to="/pristup/sesije" class="tab">Sesije</RouterLink>
      <RouterLink to="/pristup/hitni" class="tab">Hitni pristup</RouterLink>
      <RouterLink to="/pristup/zadaci" class="tab">AI zadaci</RouterLink>
      <RouterLink to="/pristup/odobrenja" class="tab">Odobrenja operacija</RouterLink>
    </nav>
    <RouterView />
  </div>
</template>
