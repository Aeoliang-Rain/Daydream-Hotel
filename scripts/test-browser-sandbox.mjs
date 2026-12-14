import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "../apps/web/node_modules/vite/dist/node/index.js";
import { withIdentity } from "./test-identity.mjs";

const browsers = [
  process.env.CHROME_BIN ??
    [
      "C:/Program Files/Google/Chrome/Application/chrome.exe",
      "/usr/local/bin/google-chrome",
      "/usr/bin/google-chrome",
    ].find(existsSync),
  process.env.EDGE_BIN ??
    [
      "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
      "/usr/bin/microsoft-edge",
    ].find(existsSync),
];
assert(browsers.every(Boolean) && new Set(browsers).size === 2, "Chrome and Edge required");
assert(process.env.STARTUP_TEST_URL, "Isolated PostgreSQL required");
const dir = mkdtempSync(join(tmpdir(), "session-suite-"));
try {
  const root = resolve("apps/web");
  const buildTest = async (name, pwa, plugins = []) => {
    process.env.VITE_ENABLE_PWA = String(pwa);
    const outDir = join(dir, name);
    await build({
      root,
      mode: "production",
      logLevel: "error",
      plugins,
      build: { outDir, emptyOutDir: true },
    });
    assert.equal(existsSync(join(outDir, "sw.js")), pwa);
    return outDir;
  };
  process.env.NODE_ENV = "production";
  const web = await buildTest("web", false);
  const pwa = await buildTest("pwa", true);
  // Dedicated test bundle emulating the local package protocol. Never publish it.
  process.env.VITE_REQUIRE_BRIDGE = "true";
  const native = await buildTest("native", false, [
    {
      name: "local-package-simulation",
      enforce: "pre",
      transform(code, id) {
        if (id.endsWith("/src/main.tsx"))
          return code.replace(/const web = [^\n]+;/, "const web = false;");
      },
    },
  ]);
  await withIdentity(dir, web, async (env) => {
    const spki = new X509Certificate(readFileSync(env.TLS_CERT)).publicKey.export({
      type: "spki",
      format: "der",
    });
    for (const bin of browsers) {
      execFileSync(process.execPath, ["scripts/browser-probe.mjs"], {
        stdio: "inherit",
        windowsHide: true,
        env: {
          ...env,
          BROWSER_BIN: bin,
          TEST_NATIVE_DIR: native,
          TEST_WEB: web,
          TEST_PWA: pwa,
          TEST_REVOCATION:
            env.TEST_LOCAL_IDENTITY === "true" && bin === browsers.at(-1) ? "true" : "false",
          TEST_SPKI: createHash("sha256").update(spki).digest("base64"),
        },
      });
    }
  });
} finally {
  rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
