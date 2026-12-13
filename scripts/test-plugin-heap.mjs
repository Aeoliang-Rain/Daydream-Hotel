import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { UploadAdmissionGate, transcode } from "../apps/api/dist/modules/files/index.js";
import { PluginStore } from "../apps/api/dist/modules/plugins.js";
import { describePlugin, registryDigest } from "../packages/contracts/dist/index.js";
import { publish } from "./plugin-publish.mjs";

const root = mkdtempSync(join(tmpdir(), "heap-"));
const path = join(root, "registry.json");
const sig = `${path}.sig`;
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pem = (k) => k.export({ type: "spki", format: "pem" });
function replace(file, data) {
  writeFileSync(`${file}.new`, data);
  renameSync(`${file}.new`, file);
}
const signature = (raw) => sign(null, raw, privateKey).toString("base64");
const usage = () => process.memoryUsage();
const gc = () => {
  global.gc();
  global.gc();
  return usage();
};
const signal = new AbortController().signal;
const image = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
  "base64",
);
const upload = new UploadAdmissionGate(1, 2);
async function seed() {
  const entries = [];
  const packed = (n, prefix = "") =>
    `${prefix}/*${'"\\\n\t'.repeat(n / 4).slice(0, n - prefix.length - 4)}*/`;
  const css = packed(262144);
  const code = packed(524288, "export default function Room(){}");
  for (let i = 0; i < 64; i++) {
    const manifest = JSON.stringify({
      slug: `plugin-${i}`,
      roomCode: String(i),
      version: "1.0.0",
      displayMode: "standard",
      name: "Room".repeat(16),
      description: "Space".repeat(60),
      category: "Tools",
      author: "Hotel".repeat(12),
      accentPreset: "amber",
      icon: "Box",
      iconPaths: Array.from({ length: 6 }, (_, j) => `M${j} 0${"L1 1".repeat(114)}`),
    });
    entries.push({ manifest, code, css, item: await describePlugin(manifest, code, css) });
  }
  await publish({ root, entries, full: true });
}
async function measure(signed) {
  const config = {
    pluginDir: root,
    builtinPluginDir: join(root, "empty"),
    pluginSigningPublicKey: signed ? pem(publicKey) : undefined,
  };
  const warm = new PluginStore(config);
  const store = new PluginStore(config);
  await warm.bundle("plugin-0", signal);
  await transcode(image);
  await new Promise(setImmediate);
  const base = gc();
  await store.current();
  const start = gc();
  const resident = start.heapUsed - base.heapUsed;
  const peak = { heapUsed: 0, external: 0, rss: 0 };
  function sample() {
    const now = usage();
    for (const k of Object.keys(peak)) peak[k] = Math.max(peak[k], now[k] - start[k]);
  }
  const timer = setInterval(sample, 1);
  try {
    await Promise.all([
      store.bundle("plugin-1", signal, sample),
      store.bundle("plugin-2", signal, sample),
      upload.run(signal, () => transcode(image)),
    ]);
    sample();
  } finally {
    clearInterval(timer);
  }
  await new Promise(setImmediate);
  const after = gc().heapUsed - start.heapUsed;
  const events = "/sys/fs/cgroup/memory.events";
  console.log({
    signed,
    registryBytes: readFileSync(path).length,
    plugins: 64,
    resident,
    peak,
    after,
    events: existsSync(events) ? readFileSync(events, "utf8") : "no cgroup",
  });
  assert(resident <= 524288 && peak.heapUsed < 6291456 && after < 1048576);
  const current = (await store.current()).registry;
  const next = { ...current, generatedAt: new Date().toISOString() };
  next.registryContentSha256 = await registryDigest(next);
  const raw = Buffer.from(JSON.stringify(next));
  if (signed) {
    const bad = Buffer.alloc(64).toString("base64");
    replace(sig, bad);
    await assert.rejects(store.bundle("plugin-0", signal));
    rmSync(sig);
    await assert.rejects(store.current());
    replace(sig, signature(readFileSync(path)));
    await store.current();
    config.pluginSigningPublicKey = pem(generateKeyPairSync("ed25519").publicKey);
    await assert.rejects(store.current());
    config.pluginSigningPublicKey = pem(publicKey);
    await store.current();
    replace(path, raw);
    await assert.rejects(store.current());
    replace(sig, signature(raw));
  } else replace(path, raw);
  const [left, right] = await Promise.all([store.current(), store.current()]);
  assert.equal(left.registry.registryContentSha256, next.registryContentSha256);
  assert.strictEqual(left.registry, right.registry);
  assert.notStrictEqual(left.registry, current);
  await Promise.all([store.bundle("plugin-0", signal), store.bundle("plugin-1", signal)]);
}
const signed = process.argv[2] === "--signed";
try {
  await seed();
  const raw = readFileSync(path);
  assert(raw.length >= 242000 && raw.length <= 262144);
  if (signed) replace(sig, signature(raw));
  await measure(signed);
} finally {
  rmSync(root, { recursive: true, force: true });
}
if (!signed) {
  // Give each mode its own V8 heap and the same warm-up before measuring.
  execFileSync(
    process.execPath,
    [...process.execArgv, fileURLToPath(import.meta.url), "--signed"],
    {
      stdio: "inherit",
    },
  );
  console.log(
    "Registry hot swap, concurrent validation, key rotation and missing/bad signatures passed",
  );
}
