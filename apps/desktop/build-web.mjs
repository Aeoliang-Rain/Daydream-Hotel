import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../web/", import.meta.url));
const outDir = fileURLToPath(new URL("./dist/", import.meta.url));
const channelArg = process.argv
  .slice(2)
  .find((arg) => arg.startsWith("--channel="))
  ?.slice("--channel=".length);
const channel = channelArg ?? process.env.DAYDREAM_CHANNEL ?? "stable";
if (channel !== "stable" && channel !== "preview") throw Error("Invalid desktop channel");
process.env.VITE_APP_CHANNEL = channel;
process.chdir(root);
await import("../web/build-guest.mjs");
process.env.VITE_REQUIRE_BRIDGE = "true";
process.env.VITE_ENABLE_PWA = "false";
const { pathToFileURL } = await import("node:url");
const vite = await import(
  new URL(
    "dist/node/index.js",
    pathToFileURL(
      createRequire(new URL("../web/package.json", import.meta.url)).resolve("vite/package.json"),
    ),
  )
);
let zodErrorUtilPatched = 0;
await vite.build({
  root,
  envFile: false,
  base: "./",
  // History navigation must never change the native document URL checked by the OS.
  plugins: [
    {
      name: "native-memory-navigation",
      enforce: "pre",
      transform(code, id) {
        if (!id.endsWith("/src/App.tsx")) return;
        if (!code.includes("BrowserRouter")) throw Error("Review native navigation");
        return code.replace(/\bBrowserRouter\b/g, "MemoryRouter");
      },
    },
    {
      name: "native-zod-error-util",
      enforce: "pre",
      transform(code, id) {
        const normalized = id.replaceAll("\\", "/").split("?")[0];
        if (!normalized.endsWith("/node_modules/zod/v3/helpers/errorUtil.js")) return;
        const marker = "(errorUtil = {})";
        if (code.split(marker).length !== 2) throw Error("Unexpected zod errorUtil module content");
        zodErrorUtilPatched++;
        return { code: code.replace(marker, "(errorUtil = Object.create(null))"), map: null };
      },
    },
  ],
  build: { outDir, emptyOutDir: true, rollupOptions: { input: `${root}native.html` } },
});
if (!zodErrorUtilPatched) throw Error("Missing zod errorUtil module");
const nativeHtml = readFileSync(`${outDir}native.html`, "utf8");
if (
  !nativeHtml.includes('type="module"') ||
  /manifest\.webmanifest|registerSW|serviceWorker/i.test(nativeHtml) ||
  readdirSync(outDir).some((n) => /^(sw\.js|workbox|manifest\.webmanifest)/.test(n))
)
  throw Error("Invalid native bundle");
