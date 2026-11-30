import { createApp } from "vue";
import { createPinia } from "pinia";
import "@fontsource-variable/inter";
import "@fontsource-variable/outfit";
import "./style.css";
import App from "./App.vue";
import router from "./router";
import { useAuthStore, installApiClient } from "./stores/auth";
import { useAppearanceStore } from "./stores/appearance";

const app = createApp(App);
const pinia = createPinia();
app.use(pinia);

useAppearanceStore(pinia);
installApiClient(useAuthStore(pinia));

app.use(router);
app.mount("#app");

// The service worker caches the app shell for offline use. Skip it in dev,
// where Vite's HMR and a persistent cache would fight each other.
if (import.meta.env.PROD && "serviceWorker" in navigator) {
  navigator.serviceWorker.register("/sw.js").catch((error) => {
    console.error("Service worker registration failed", error);
  });
}
