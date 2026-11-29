<script setup lang="ts">
import { computed, ref } from "vue";
import { Github } from "lucide-vue-next";
import { useDismiss } from "../composables/useDismiss";

type AppId = "calendar" | "tracker" | "auth";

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
];

// The app we are in stays on the current origin, so local builds don't jump to production.
const appLinks = computed(() =>
  apps.map((app) => ({ ...app, url: app.id === props.current ? window.location.origin : app.url })),
);
const repository = computed(() => apps.find((app) => app.id === props.current)?.repo ?? "");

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
        class="absolute top-[calc(100%+0.5rem)] right-0 z-40 w-72 origin-top-right rounded-2xl border border-line bg-overlay p-4 shadow-(--shadow-overlay)"
      >
        <p class="display-text text-title m-0 mb-3 px-1">Legacy <span class="text-muted">Apps</span></p>
        <div class="grid grid-cols-3 gap-1">
          <a
            v-for="app in appLinks"
            :key="app.id"
            role="menuitem"
            :href="app.url"
            :aria-current="app.id === current ? 'page' : undefined"
            class="pressable flex flex-col items-center gap-2 rounded-xl p-2 no-underline"
            :class="app.id === current ? '!bg-fg/8' : 'hover:bg-fg/6'"
          >
            <span class="relative block size-12">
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
            </span>
            <span class="text-meta text-fg text-center font-medium leading-tight">{{ app.name }}</span>
          </a>
        </div>
        <div class="mx-1 mt-3 mb-1 h-px bg-line" />
        <div class="flex justify-center">
          <a
            :href="repository"
            :aria-label="`${apps.find((app) => app.id === current)?.name} source on GitHub`"
            title="View source on GitHub"
            target="_blank"
            rel="noopener noreferrer"
            class="icon-btn text-muted hover:bg-fg/6 hover:text-fg size-9 border-0 bg-transparent"
          >
            <Github :size="20" />
          </a>
        </div>
      </div>
    </Transition>
  </div>
</template>
