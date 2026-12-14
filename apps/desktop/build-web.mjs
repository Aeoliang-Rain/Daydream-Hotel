import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../web/", import.meta.url));
const outDir = fileURLToPath(new URL("./dist/", import.meta.url));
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
  ],
  build: { outDir, emptyOutDir: true, rollupOptions: { input: `${root}native.html` } },
});
if (
  !readFileSync(`${outDir}native.html`, "utf8").includes('type="module"') ||
  readdirSync(outDir).some((n) => /^(sw\.js|workbox|manifest\.webmanifest)/.test(n))
)
  throw Error("Invalid native bundle");
