<script setup lang="ts">
import { computed, ref } from "vue";
import { Github } from "lucide-vue-next";
import { useDismiss } from "../composables/useDismiss";

type AppId = "calendar" | "tracker" | "auth" | "casino";

const props = defineProps<{ current: AppId }>();

const apps = [
  {
    id: "calendar" as const,
    name: "Calendar",
    url: "https://calendar.legacy-group.tech",
    repo: "https://github.com/Legacy-xForce/legacy-calendar",
  },
  {
    id: "tracker" as const,
    name: "Tracker",
    url: "https://tracker.legacy-group.tech",
    repo: "https://github.com/Legacy-xForce/legacytracker",
  },
  {
    id: "auth" as const,
    name: "Auth",
    url: "https://auth.legacy-group.tech",
    repo: "https://github.com/Legacy-xForce/legacy-auth",
  },
  {
    id: "casino" as const,
    name: "Casino",
    url: "https://casino.legacy-group.tech",
    repo: "https://github.com/Legacy-xForce/legacy-casino",
  },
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
        aria-label="Legacy Apps"
        class="absolute top-[calc(100%+0.5rem)] right-0 z-40 w-80 origin-top-right rounded-2xl border border-line bg-overlay p-4 shadow-(--shadow-overlay)"
      >
        <p class="display-text text-title m-0 mb-3 px-1">Legacy <span class="text-muted">Apps</span></p>
        <div class="grid grid-cols-4 gap-1">
          <div
            v-for="app in appLinks"
            :key="app.id"
            class="relative flex flex-col items-center gap-2 rounded-xl p-2"
            :class="app.id === current ? '!bg-fg/8' : 'hover:bg-fg/6'"
          >
            <a
              role="menuitem"
              :href="app.url"
              :aria-current="app.id === current ? 'page' : undefined"
              class="pressable flex flex-col items-center gap-2 no-underline"
            >
              <span class="relative block size-12">
                <img
                  v-if="app.id === 'casino'"
                  src="/brand/casino.svg"
                  class="absolute inset-0 size-full"
                  alt=""
                  aria-hidden="true"
                />
                <template v-else>
                  <img
                    :src="`/brand/${app.id}-dark.svg`"
                    class="brand-mark-dark absolute inset-0 size-full"
                    alt=""
                    aria-hidden="true"
                  />
                  <img
                    :src="`/brand/${app.id}-light.svg`"
                    class="brand-mark-light absolute inset-0 hidden size-full"
                    alt=""
                    aria-hidden="true"
                  />
                </template>
              </span>
              <span class="text-meta text-fg text-center font-medium leading-tight">{{ app.name }}</span>
            </a>
            <a
              :href="app.repo"
              :aria-label="`${app.name} source on GitHub`"
              title="View source on GitHub"
              target="_blank"
              rel="noopener noreferrer"
              class="pressable text-muted hover:text-fg absolute right-1 bottom-6 flex size-5 items-center justify-center rounded-full bg-fg/8"
            >
              <Github :size="12" />
            </a>
          </div>
        </div>
      </div>
    </Transition>
  </div>
</template>
