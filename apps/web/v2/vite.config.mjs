import { createHash } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, relative } from "node:path";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { formatNotice, labels, summaryOf } from "./legal/statement.ts";
const product = process.env.VITE_PRODUCT ?? "traveler";
if (!["traveler", "studio", "admin"].includes(product)) throw Error("Unknown product");
process.env.VITE_PRODUCT = product;
function port(name, fallback) {
  const n = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(n) || n < 1024 || n > 65535) throw Error(name);
  return n;
}
function devOptions() {
  const { DDH_UI_HOST: host, DDH_UI_KEY: key, DDH_UI_CERT: cert } = process.env;
  if (!host && !key && !cert) return {};
  if (!host || !key || !cert || !/^([a-z0-9-]+\.)+(test|localhost)$/.test(host))
    throw Error("Use a local test hostname and provide TLS files");
  const root = realpathSync(fileURLToPath(new URL("../../../", import.meta.url)));
  const p = realpathSync(key);
  const link = relative(root, p);
  if (!isAbsolute(link) && !link.startsWith(`..${process.platform === "win32" ? "\\" : "/"}`))
    throw Error("Store development keys outside the repository");
  const addr = process.env.DDH_UI_BIND ?? "127.0.0.1";
  if (!["127.0.0.1", "127.0.0.2"].includes(addr)) throw Error("Loopback required");
  const n = port("DDH_UI_PORT", 5173);
  return {
    host: addr,
    port: n,
    https: { key: readFileSync(p), cert: readFileSync(cert) },
    allowedHosts: [host],
    cors: false,
    hmr: { protocol: "wss", clientPort: n },
    headers: {
      "Content-Security-Policy": "frame-ancestors 'self'",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
    },
    proxy: {
      "/client": {
        ws: true,
        target: `http://127.0.0.1:${port("DDH_CLIENT_PORT", { traveler: 4931, studio: 4932, admin: 4933 }[product])}`,
      },
    },
  };
}
export default defineConfig(({ command }) => ({
  root: fileURLToPath(new URL(".", import.meta.url)),
  base: "./",
  publicDir: fileURLToPath(new URL("../../../platform/device/dist", import.meta.url)),
  plugins: [
    react(),
    {
      name: "bundled-entry-notice",
      apply: "build",
      generateBundle() {
        const version =
          process.env.VITE_BUILD_VERSION === "0.2.1-preview" ? "0.2.1-preview" : "0.2.1";
        const template = readFileSync(new URL("./legal/notice.md", import.meta.url), "utf8");
        const text = formatNotice(template, product, version);
        const summary = summaryOf(text);
        if (!summary.length) throw Error("Invalid bundled software notice");
        const digest = createHash("sha256").update(text).digest("hex");
        this.emitFile({
          type: "asset",
          fileName: "notice.json",
          source: JSON.stringify({
            app: product,
            title: labels[product],
            language: "zh-CN",
            version,
            text,
            summary,
            digest,
          }),
        });
      },
    },
  ],
  // Worker entry points load after login. Discover QuickJS before opening
  // a dream so the first worker cannot trigger a dependency reload.
  optimizeDeps: { include: ["@jitl/quickjs-wasmfile-release-sync", "quickjs-emscripten-core"] },
  worker: { format: "es", rollupOptions: { output: { entryFileNames: "device/[name].js" } } },
  build: {
    outDir: `dist/${product}`,
    emptyOutDir: true,
    assetsInlineLimit: 2048,
    chunkSizeWarningLimit: 850,
  },
  server: {
    host: "127.0.0.1",
    strictPort: true,
    // On Windows editors can briefly expose an empty file between truncate
    // and write. Avoid invalidating the refresh boundary during that gap.
    ...(process.platform === "win32"
      ? { watch: { awaitWriteFinish: { stabilityThreshold: 50, pollInterval: 10 } } }
      : {}),
    proxy: {
      "/client": {
        ws: true,
        target: `http://127.0.0.1:${{ traveler: 4931, studio: 4932, admin: 4933 }[product]}`,
      },
    },
    ...(command === "serve" ? devOptions() : {}),
  },
}));
