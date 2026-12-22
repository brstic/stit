<script setup lang="ts">
import { RouterLink, RouterView } from 'vue-router'
</script>

<template>
  <div class="page">
    <header class="page-head">
      <div>
        <h1>Sessions and permissions</h1>
        <p class="lead">Who has access right now, under which rule and until when — and how that access is ended.</p>
      </div>
    </header>
    <nav class="tabs" aria-label="Access">
      <RouterLink to="/access/sessions" class="tab">Sessions</RouterLink>
      <RouterLink to="/access/break-glass" class="tab">Break-glass access</RouterLink>
      <RouterLink to="/access/tasks" class="tab">AI tasks</RouterLink>
      <RouterLink to="/access/approvals" class="tab">Operation approvals</RouterLink>
      <RouterLink to="/access/keys" class="tab">My keys</RouterLink>
    </nav>
    <RouterView />
  </div>
</template>
