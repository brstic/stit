<script setup lang="ts">
import { RouterLink } from 'vue-router'
import Icon from '@/components/Icon.vue'
</script>

<template>
  <div class="page">
    <div class="state">
      <span class="state-icon"><Icon name="search" /></span>
      <h3>Page not found</h3>
      <p>This address does not lead to any part of the console.</p>
      <RouterLink to="/" class="btn btn-sm">Go to home</RouterLink>
    </div>
  </div>
</template>
