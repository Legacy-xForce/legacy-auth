/**
 * Legacy Auth service worker.
 *
 * Caches the SPA shell and its fingerprinted assets so the console still opens
 * without a network connection. API, OIDC and profile-picture responses are
 * deliberately never stored: they are session- and user-specific.
 *
 * Bump VERSION when the caching behaviour changes so old caches are evicted on
 * the next activation.
 */
const VERSION = 1;
const CACHE = `legacy-auth-shell-v${VERSION}`;
const SHELL_URL = "/index.html";

const PRECACHE = [
  "/manifest.webmanifest",
  "/favicon.svg",
  "/favicon.ico",
  "/apple-touch-icon.png",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/icon-maskable-512.png",
];

// Same-origin paths that must always hit the network. This covers the legacy
// API, the OpenID Provider endpoints, the API docs and user avatars.
const NETWORK_ONLY = [
  "/auth",
  "/admin",
  "/oidc",
  "/authorize",
  "/token",
  "/userinfo",
  "/logout",
  "/interaction",
  "/.well-known",
  "/docs",
  "/openapi.json",
  "/health",
];

function isNetworkOnly(pathname) {
  return NETWORK_ONLY.some((prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

/**
 * Cache the shell plus everything it needs to render any route. The service
 * worker is registered after load, so the initial page's assets were fetched
 * before it could observe them — discover them from the built HTML instead.
 * Vite's dynamic imports are relative to the entry chunk, so follow those too;
 * otherwise a deep link to /login would need an uncached lazy chunk offline.
 */
async function precacheShell() {
  const response = await fetch(SHELL_URL, { cache: "reload" });
  if (!response.ok) throw new Error(`Cannot cache app shell (${response.status})`);

  const cache = await caches.open(CACHE);
  await cache.put(SHELL_URL, response.clone());

  const html = await response.text();
  const queue = [...PRECACHE];
  // Vite emits <script src="/assets/..."> and <link href="/assets/...">.
  for (const match of html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)) queue.push(match[1]);

  const seen = new Set();
  const origin = self.location.origin;
  while (queue.length > 0) {
    const url = queue.shift();
    if (seen.has(url)) continue;
    seen.add(url);

    let asset = await cache.match(url);
    if (!asset) {
      try {
        asset = await fetch(url);
      } catch {
        continue;
      }
      if (!asset.ok) continue;
      await cache.put(url, asset.clone());
    }

    // Only JS/CSS/HTML can reference other assets; skip icons and fonts.
    if (!/\.(?:js|css|html)$/.test(url)) continue;
    const text = await asset.text();
    // Fontsource and other CSS assets: url(/assets/...) / url(./file.woff2).
    for (const match of text.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)) {
      if (/^(data|blob):/.test(match[1])) continue;
      queue.push(new URL(match[1], origin + url).pathname);
    }
    // Vite's dynamic imports use backticks: import(`./Chunk-hash.js`).
    for (const match of text.matchAll(/["'`](\.\/[\w.-]+\.(?:js|css))["'`]/g)) {
      queue.push(new URL(match[1], origin + url).pathname);
    }
    // Its preload helper also lists every lazy chunk as "assets/Chunk-hash.js".
    for (const match of text.matchAll(/["'`](assets\/[\w.-]+\.(?:js|css))["'`]/g)) {
      queue.push(`/${match[1]}`);
    }
  }
}

async function networkFirstShell(request) {
  const cache = await caches.open(CACHE);
  try {
    const response = await fetch(request);
    if (response.ok) await cache.put(SHELL_URL, response.clone());
    return response;
  } catch {
    const cached = await cache.match(SHELL_URL);
    return cached ?? new Response("Offline, and no cached app shell is available.", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }
}

async function cacheFirst(request) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(request);
  if (cached) return cached;
  const response = await fetch(request);
  if (response.ok) await cache.put(request, response.clone());
  return response;
}

async function staleWhileRevalidate(request) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(request);
  const updated = fetch(request)
    .then((response) => (response.ok ? cache.put(request, response.clone()).then(() => response) : response))
    .catch(() => null);
  if (cached) return cached;
  return (await updated) ?? (await cache.match(request)) ?? Response.error();
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    precacheShell()
      .catch((error) => console.error("[sw] shell precache failed", error))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)));
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin || isNetworkOnly(url.pathname)) return;

  if (request.mode === "navigate") {
    event.respondWith(networkFirstShell(request));
  } else if (url.pathname.startsWith("/assets/")) {
    // Fingerprinted filenames never change for a given build.
    event.respondWith(cacheFirst(request));
  } else {
    event.respondWith(staleWhileRevalidate(request));
  }
});
