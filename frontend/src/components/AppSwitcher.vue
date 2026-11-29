<script setup lang="ts">
import { computed, ref } from "vue";
import { useDismiss } from "../composables/useDismiss";

type AppId = "calendar" | "tracker" | "auth";

const props = defineProps<{ current: AppId }>();

const apps: { id: AppId; name: string; url: string }[] = [
  { id: "calendar", name: "Legacy Calendar", url: "https://calendar.legacy-group.tech" },
  { id: "tracker", name: "Legacy Tracker", url: "https://tracker.legacy-group.tech" },
  { id: "auth", name: "Legacy Auth", url: "https://auth.legacy-group.tech" },
];

const repositories: { id: AppId; name: string; url: string }[] = [
  { id: "calendar", name: "Legacy Calendar", url: "https://github.com/Legacy-xForce/legacy-calendar" },
  { id: "tracker", name: "Legacy Tracker", url: "https://github.com/Legacy-xForce/legacytracker" },
  { id: "auth", name: "Legacy Auth", url: "https://github.com/Legacy-xForce/legacy-auth" },
];

// The app we are in stays on the current origin, so local builds don't jump to production.
const appLinks = computed(() =>
  apps.map((app) => ({ ...app, url: app.id === props.current ? window.location.origin : app.url })),
);

const open = ref(false);
const root = ref<HTMLElement | null>(null);
useDismiss(root, open);
</script>

<template>
  <div ref="root" class="relative">
    <button
      type="button"
      class="icon-btn size-10 rounded-full border border-line bg-raised/70 backdrop-blur"
      aria-label="Legacy apps"
      aria-haspopup="menu"
      :aria-expanded="open"
      @click="open = !open"
    >
      <svg viewBox="0 0 18 18" class="size-4" fill="currentColor" aria-hidden="true">
        <circle cx="3" cy="3" r="1.5" />
        <circle cx="9" cy="3" r="1.5" />
        <circle cx="15" cy="3" r="1.5" />
        <circle cx="3" cy="9" r="1.5" />
        <circle cx="9" cy="9" r="1.5" />
        <circle cx="15" cy="9" r="1.5" />
        <circle cx="3" cy="15" r="1.5" />
        <circle cx="9" cy="15" r="1.5" />
        <circle cx="15" cy="15" r="1.5" />
      </svg>
    </button>

    <Transition name="pop">
      <div
        v-if="open"
        role="menu"
        aria-label="Legacy apps"
        class="absolute top-[calc(100%+0.5rem)] right-0 z-40 w-64 origin-top-right rounded-2xl border border-line bg-overlay p-1.5 shadow-(--shadow-overlay)"
      >
        <p class="eyebrow m-0 px-2.5 pt-1.5 pb-1">Apps</p>
        <a
          v-for="app in appLinks"
          :key="app.id"
          role="menuitem"
          :href="app.url"
          :aria-current="app.id === current ? 'page' : undefined"
          class="flex h-10 items-center gap-3 rounded-[10px] px-2.5 text-meta font-medium no-underline"
          :class="
            app.id === current
              ? '!bg-fg/8 text-fg'
              : 'text-muted hover:bg-fg/6 hover:text-fg'
          "
        >
          <span
            class="size-2 shrink-0 rounded-full"
            :class="app.id === current ? 'bg-accent' : 'bg-fg/25'"
            aria-hidden="true"
          ></span>
          <span class="flex-1">{{ app.name }}</span>
          <span v-if="app.id === current" class="text-xs text-subtle">Current</span>
        </a>

        <div class="mx-1 my-1.5 h-px bg-line" />
        <p class="eyebrow m-0 px-2.5 pb-1">Source on GitHub</p>
        <a
          v-for="repo in repositories"
          :key="repo.id"
          role="menuitem"
          :href="repo.url"
          :aria-label="`${repo.name} source on GitHub`"
          target="_blank"
          rel="noopener noreferrer"
          class="text-muted hover:bg-fg/6 hover:text-fg flex h-10 items-center gap-3 rounded-[10px] px-2.5 text-meta font-medium no-underline"
        >
          <span class="text-subtle w-4 shrink-0 text-center text-xs" aria-hidden="true">GH</span>
          <span class="flex-1">{{ repo.name }}</span>
          <span class="text-subtle text-xs" aria-hidden="true">↗</span>
        </a>
      </div>
    </Transition>
  </div>
</template>
