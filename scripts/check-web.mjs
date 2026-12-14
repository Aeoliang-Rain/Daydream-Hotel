import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
const dir = "apps/web/dist";
const graph = JSON.parse(readFileSync(join(dir, ".vite/manifest.json"), "utf8"));
const seen = new Set();
function walk(key) {
  if (seen.has(key)) return;
  seen.add(key);
  assert(!/guest-runtime|miniapps|lucide|password-|zxcvbn/.test(key));
  for (const child of graph[key].imports ?? []) walk(child);
}
walk("index.html");
const entry = statSync(join(dir, graph["index.html"].file)).size;
assert(entry < 500000);
assert(Object.keys(graph).some((k) => k.includes("guest-runtime") && graph[k].isDynamicEntry));
assert(readFileSync(join(dir, "index.html"), "utf8").includes("frame-src 'none'"));
assert(!Object.keys(graph).some((k) => /password-dictionaries|zxcvbn/.test(k)));
const sw = existsSync(join(dir, "sw.js"));
assert.equal(sw, process.env.VITE_ENABLE_PWA === "true");
for (const file of readdirSync(dir, { recursive: true })) {
  const path = join(dir, file);
  if (!statSync(path).isFile()) continue;
  assert(!file.endsWith(".map"));
  for (const marker of [process.env.INTERNAL_PROXY_SECRET, "INTERNAL_PROXY_SECRET"]) {
    if (marker) assert(!readFileSync(path).includes(marker), file);
  }
}
const declarations = new Set();
function audit(name) {
  if (declarations.has(name)) return;
  declarations.add(name);
  const source = readFileSync(join("packages/sdk/dist", `${name}.d.ts`), "utf8");
  assert(
    !/apiFetch|__DAYDREAM_BRIDGE__|declare global|useHostShellFileUpload|\.\/(?:client|host|shell|asset-cache)\.js/.test(
      source,
    ),
  );
  for (const [, child] of source.matchAll(/["']\.\/([\w-]+)\.js["']/g)) audit(child);
}
audit("index");
console.log({
  publicTypes: [...declarations],
  sw,
  entry,
  staticGraph: [...seen],
  sourceMaps: 0,
  secretMarkers: 0,
});
