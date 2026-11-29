<script setup lang="ts">
// The shield-and-keyhole mark from the approved icon pack, copied verbatim.
// The light glyph is used with the console's light theme.
withDefaults(defineProps<{ size?: 'sm' | 'lg' }>(), { size: 'sm' });
</script>

<template>
  <span class="relative inline-block" :class="size === 'lg' ? 'size-7' : 'size-6'">
    <img src="/brand/auth-dark.svg" class="brand-mark-dark absolute inset-0 size-full" alt="" aria-hidden="true" />
    <img src="/brand/auth-light.svg" class="brand-mark-light absolute inset-0 hidden size-full" alt="" aria-hidden="true" />
  </span>
</template>
