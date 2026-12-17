<script setup lang="ts">
import { useId } from 'vue'

// The shield is split down the middle: the left half is solid (what is
// confirmed), the right half is built in bars (protection in levels).
withDefaults(defineProps<{ size?: number; wordmark?: boolean }>(), { size: 28, wordmark: false })
const clip = useId()
</script>

<template>
  <span class="logo" :class="{ 'has-wordmark': wordmark }">
    <svg class="logo-mark" :width="size" :height="size" viewBox="0 0 64 64" role="img" aria-label="STIT">
      <clipPath :id="clip">
        <path d="M32 3.5c7 5 15 7.5 24 8V30c0 14.5-9.5 24.5-24 30.5C17.5 54.5 8 44.5 8 30V11.5c9-.5 17-3 24-8Z" />
      </clipPath>
      <g :clip-path="`url(#${clip})`" fill="currentColor">
        <rect x="0" y="0" width="30.4" height="64" />
        <rect x="33.6" y="0" width="30.4" height="19.5" />
        <rect x="33.6" y="23" width="30.4" height="8" opacity=".78" />
        <rect x="33.6" y="34.5" width="30.4" height="8" opacity=".56" />
        <rect x="33.6" y="46" width="30.4" height="18" opacity=".34" />
      </g>
    </svg>
    <svg v-if="wordmark" class="logo-word" :height="size * 0.5" viewBox="0 0 110 32" aria-hidden="true">
      <g fill="none" stroke="currentColor" stroke-width="5.2" stroke-linecap="butt" stroke-linejoin="round">
        <path d="M21.2 7.6C18.9 5 15.7 3.6 12 3.6c-5 0-8.4 2.5-8.4 6 0 8.8 17.6 3.6 17.6 12.6 0 3.8-3.5 6.2-8.8 6.2-4.2 0-7.7-1.5-10-4.2" />
        <path d="M32 3.6H58M45 3.6V31" />
        <path d="M70 1V31" />
        <path d="M82 3.6H108M95 3.6V31" />
      </g>
    </svg>
  </span>
</template>

<style scoped>
.logo {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  line-height: 0;
}
.logo-mark {
  color: var(--brand);
  flex: none;
}
.logo-word {
  color: var(--text);
  width: auto;
}
</style>
