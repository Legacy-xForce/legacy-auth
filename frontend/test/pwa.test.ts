import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const read = (path: string) => readFile(resolve(root, path), "utf8");

type Manifest = {
  name: string;
  short_name: string;
  start_url: string;
  scope: string;
  display: string;
  theme_color: string;
  background_color: string;
  icons: { src: string; sizes: string; type: string; purpose?: string }[];
};

const manifest = JSON.parse(await read("public/manifest.webmanifest")) as Manifest;

describe("PWA manifest", () => {
  test("has the fields Chrome requires to offer installation", () => {
    expect(manifest.name).toBeTruthy();
    expect(manifest.short_name).toBeTruthy();
    expect(manifest.start_url).toBe("/");
    expect(manifest.scope).toBe("/");
    expect(["standalone", "fullscreen", "minimal-ui"]).toContain(manifest.display);
  });

  test("ships the installable 192px and 512px icons, including a maskable one", () => {
    expect(manifest.icons.length).toBeGreaterThanOrEqual(2);
    for (const icon of manifest.icons) {
      expect(existsSync(resolve(root, "public", icon.src.replace(/^\//, "")))).toBe(true);
      expect(icon.type).toBe("image/png");
    }
    expect(manifest.icons.some((icon) => icon.sizes === "192x192" && icon.purpose !== "maskable")).toBe(true);
    expect(manifest.icons.some((icon) => icon.sizes === "512x512" && icon.purpose !== "maskable")).toBe(true);
    expect(manifest.icons.some((icon) => icon.purpose === "maskable")).toBe(true);
  });

  test("stays in sync with the brand pack's icon metadata", async () => {
    const pack = JSON.parse(await read("public/manifest-icons.json"));
    expect(manifest.theme_color).toBe(pack.theme_color);
    expect(manifest.background_color).toBe(pack.background_color);
    expect(manifest.icons).toEqual(pack.icons);
  });
});

describe("PWA wiring", () => {
  test("index.html links the manifest", async () => {
    const html = await read("index.html");
    expect(html).toContain('rel="manifest"');
    expect(html).toContain('href="/manifest.webmanifest"');
  });

  test("the app registers the service worker in production builds only", async () => {
    const main = await read("src/main.ts");
    expect(main).toContain('import.meta.env.PROD');
    expect(main).toContain('navigator.serviceWorker.register("/sw.js")');
  });

  test("the service worker installs, claims clients and handles fetches", async () => {
    const sw = await read("public/sw.js");
    expect(sw).toContain('addEventListener("install"');
    expect(sw).toContain('addEventListener("activate"');
    expect(sw).toContain('addEventListener("fetch"');
    expect(sw).toContain("clients.claim()");
    expect(sw).toContain("skipWaiting()");
    // Session-specific endpoints must never be cached.
    for (const prefix of ["/auth", "/admin", "/authorize", "/token", "/userinfo", "/logout"]) {
      expect(sw).toContain(`"${prefix}"`);
    }
  });
});
