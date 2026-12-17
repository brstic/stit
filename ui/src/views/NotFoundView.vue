<script setup lang="ts">
import { RouterLink } from 'vue-router'
import Icon from '@/components/Icon.vue'
</script>

<template>
  <div class="page">
    <div class="state">
      <span class="state-icon"><Icon name="search" /></span>
      <h3>Stranica ne postoji</h3>
      <p>Adresa ne vodi ni do jednog dela konzole.</p>
      <RouterLink to="/" class="btn btn-sm">Na početnu</RouterLink>
    </div>
  </div>
</template>
