import { createHash } from "node:crypto";
import { readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { buildVersion } from "./buildVersion.ts";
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
      "/index.html-runtime/": {
        target: `http://127.0.0.1:${port("DDH_CLIENT_PORT", { traveler: 4931, studio: 4932, admin: 4933 }[product])}`,
      },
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
      name: "browser-backend-dev",
      apply: "serve",
      configureServer(server) {
        server.middlewares.use((req, _res, next) => {
          if (req.url === "/device/browser.worker.js")
            req.url = "/browser/browser.worker.ts?worker_file&type=module";
          next();
        });
      },
    },
    {
      name: "browser-offline-shell",
      apply: "build",
      writeBundle({ dir }) {
        // Inventory only immutable build outputs. Never cache a hotel response,
        // a login page, an opaque route or a private bootstrap challenge.
        const root = resolve(dir);
        const names = readdirSync(root, { recursive: true, withFileTypes: true })
          .filter((f) => f.isFile())
          .map((f) => relative(root, resolve(f.parentPath, f.name)).replaceAll("\\", "/"))
          .filter(
            (f) =>
              f === "index.html" ||
              f === "notice.json" ||
              f.startsWith("assets/") ||
              f.startsWith("device/"),
          )
          .sort();
        if (!names.includes("device/browser.worker.js")) throw Error("Browser worker missing");
        const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
        const files = Object.fromEntries(
          names.map((n) => [n, sha(readFileSync(resolve(root, n)))]),
        );
        const revision = sha(JSON.stringify(files));
        const script = readFileSync(new URL("./browser/shell.js", import.meta.url), "utf8");
        writeFileSync(
          resolve(root, "browser-shell.js"),
          `globalThis.ddhShell=${JSON.stringify({ files, revision })};\n${script}`,
        );
      },
    },
    {
      name: "product-tree-shake",
      enforce: "pre",
      apply: "build",
      resolveId(source) {
        if (product !== "studio" && source === "./StudioView") return "\0stub:StudioView";
        if (product !== "traveler" && source === "./TravelerView") return "\0stub:TravelerView";
        if (product !== "admin" && source === "./AdminView") return "\0stub:AdminView";
        if (product === "traveler" && source === "./LegalEditor") return "\0stub:LegalEditor";
        if (product !== "admin" && source === "./TransferPanel") return "\0stub:TransferPanel";
        if (product !== "traveler" && source === "./AutomationPanel")
          return "\0stub:AutomationPanel";
        if (product === "admin" && source === "./PrivacyPanel") return "\0stub:PrivacyPanel";
        return null;
      },
      load(id) {
        if (id === "\0stub:StudioView") return "export const StudioView = () => null;";
        if (id === "\0stub:TravelerView")
          return "export const TravelerWorkspace = () => null; export const TravelerDreams = () => null;";
        if (id === "\0stub:AdminView") return "export const AdminView = () => null;";
        if (id === "\0stub:LegalEditor") return "export const LegalEditor = () => null;";
        if (id === "\0stub:TransferPanel") return "export const TransferPanel = () => null;";
        if (id === "\0stub:AutomationPanel") return "export const AutomationPanel = () => null;";
        if (id === "\0stub:PrivacyPanel") return "export const PrivacyPanel = () => null;";
        return null;
      },
    },
    {
      name: "bundled-entry-notice",
      apply: "build",
      generateBundle(_options, bundle) {
        // A standalone Web build must carry the same licensed faces as the installers.
        const fonts = JSON.parse(
          readFileSync(new URL("./art/fonts/sources.json", import.meta.url), "utf8"),
        );
        for (const file of [
          "NotoSansSC-VF.ttf",
          "NotoSerifSC-subset.woff2",
          "JetBrainsMono-VF.woff2",
          "NotoSansSC-OFL.txt",
          "NotoSerifSC-OFL.txt",
          "JetBrainsMono-OFL.txt",
          "NOTICE.txt",
        ]) {
          const source = readFileSync(new URL(`./art/fonts/${file}`, import.meta.url));
          const locked = fonts.find((entry) => entry.file === file);
          if (
            file !== "NOTICE.txt" &&
            locked?.sha256 !== createHash("sha256").update(source).digest("hex")
          )
            throw Error(`Font or license has changed: ${file}`);
          if (file.endsWith(".txt")) {
            this.emitFile({ type: "asset", fileName: file, source });
          } else if (
            !Object.values(bundle).some(
              (asset) =>
                asset.type === "asset" &&
                asset.fileName.startsWith(`assets/${file.split(".")[0]}-`) &&
                createHash("sha256").update(asset.source).digest("hex") === locked.sha256,
            )
          ) {
            throw Error(`Bundled font missing or changed: ${file}`);
          }
        }
        const version = buildVersion(process.env.VITE_BUILD_VERSION);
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
        // Keep CI/release worker path contract satisfied when admin omits the guest QuickJS worker.
        if (product === "admin" && !("device/program.worker.js" in bundle)) {
          this.emitFile({
            type: "asset",
            fileName: "device/program.worker.js",
            source: "export {};\n",
          });
        }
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
    rollupOptions: {
      output: {
        manualChunks(id) {
          const normalized = id.replace(/\\/g, "/");
          if (
            normalized.includes("/node_modules/react/") ||
            normalized.includes("/node_modules/react-dom/") ||
            normalized.includes("/node_modules/scheduler/")
          ) {
            return "react-vendor";
          }
          if (
            normalized.includes("/node_modules/@fluentui/") ||
            normalized.includes("/node_modules/@griffel/")
          ) {
            return "fluent-ui";
          }
          return undefined;
        },
      },
    },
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
      "/index.html-runtime/": {
        target: `http://127.0.0.1:${{ traveler: 4931, studio: 4932, admin: 4933 }[product]}`,
      },
      "/client": {
        ws: true,
        target: `http://127.0.0.1:${{ traveler: 4931, studio: 4932, admin: 4933 }[product]}`,
      },
    },
    ...(command === "serve" ? devOptions() : {}),
  },
}));
