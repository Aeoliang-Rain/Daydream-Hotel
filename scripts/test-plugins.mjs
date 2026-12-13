import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PluginReadGate, PluginStore } from "../apps/api/dist/modules/plugins.js";
import {
  PluginRegistryItemSchema,
  describePlugin,
  verifyBundle,
} from "../packages/contracts/dist/index.js";
import { fixture } from "./plugin-fixtures.mjs";
import { publish } from "./plugin-publish.mjs";

const temp = mkdtempSync(join(tmpdir(), "releases-"));
const seed = join(temp, "builtin");
const root = join(temp, "external");
const store = new PluginStore({ builtinPluginDir: seed, pluginDir: root });
const load = async (slug) =>
  (await (await store.bundle(slug, new AbortController().signal)).json()).data;
const original = await fixture();
const other = await fixture("a".repeat(64), "02");
const style = await fixture("sample", "01", "standard", "body{color:red}");
const mode = await fixture("sample", "01", "immersive");
assert.equal(new Set([original, style, mode].map((x) => x.item.releaseDir)).size, 3);
assert.equal(other.item.releaseDir.length, 90);
try {
  const room = { ...JSON.parse(original.manifest), name: "茶室 123", iconPaths: ["M1 2L3 4"] };
  const valid = await describePlugin(JSON.stringify(room), original.code, original.css);
  for (const field of ["name", "description", "author", "category", "roomCode"]) {
    for (const symbol of ["\u{1f375}", "\u{1f1e8}\u{1f1f3}", "1\uFE0F\u20E3"]) {
      const value = symbol + room[field];
      await assert.rejects(
        describePlugin(JSON.stringify({ ...room, [field]: value }), original.code, original.css),
      );
      assert(!PluginRegistryItemSchema.safeParse({ ...valid, [field]: value }).success);
    }
  }
  const sample = join(temp, "miniapps", "sample");
  for (const dir of [sample, join(temp, "apps"), join(temp, "packages")])
    mkdirSync(dir, { recursive: true });
  writeFileSync(join(temp, "pnpm-lock.yaml"), "");
  cpSync("templates", join(temp, "templates"), { recursive: true });
  cpSync("templates/miniapp-starter", sample, { recursive: true });
  for (const args of [[], ["--miniapp", "sample"]]) {
    const guard = () =>
      spawnSync(process.execPath, [resolve("scripts/check-guards.mjs"), ...args], {
        cwd: temp,
        encoding: "utf8",
      });
    const manifest = join(sample, "manifest.json");
    writeFileSync(manifest, JSON.stringify(room));
    const good = guard();
    assert.equal(good.status, 0, good.stderr);
    writeFileSync(manifest, JSON.stringify(room).replace("茶室", "\\ud83c\\udf75茶室"));
    const bad = guard();
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /\[ZERO-EMOJI\] miniapps\/sample\/manifest.json/);
  }
  const expected = await publish({ root: seed, entries: [original, other], full: true });
  assert.equal((await store.current()).registry.plugins.length, 2);
  mkdirSync(join(root, "releases"), { recursive: true });
  const opts = { seed, root, expected, entries: [style] };
  const results = await Promise.allSettled([publish(opts), publish(opts)]);
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  await assert.rejects(publish(opts));
  const current = await load("sample");
  await verifyBundle(style.item, current);
  await assert.rejects(verifyBundle(original.item, current));
  const js = join(root, "releases", style.item.releaseDir, "entry.js");
  writeFileSync(js, "corrupt");
  await assert.rejects(load("sample"));
  await verifyBundle(other.item, await load(other.item.slug));
  await assert.rejects(publish({ root, entries: [style], full: true }));
  const path = join(root, "registry.json");
  const raw = JSON.parse(readFileSync(path));
  raw.plugins[0].name = "tampered";
  writeFileSync(path, JSON.stringify(raw));
  await assert.rejects(store.current());
  renameSync(path, `${path}.broken`);
  mkdirSync(path);
  await assert.rejects(store.current());
  rmSync(path, { recursive: true });
  await publish({ root, entries: [], full: true });
  assert.equal((await store.current()).registry.plugins.length, 0);
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const signed = new PluginStore({
    pluginDir: root,
    builtinPluginDir: seed,
    pluginSigningPublicKey: publicKey.export({ format: "pem", type: "spki" }),
  });
  await assert.rejects(signed.current());
  await publish({ root, entries: [mode], full: true, privateKey });
  assert.equal((await signed.current()).registry.plugins.length, 1);
  writeFileSync(path, readFileSync(join(seed, "registry.json")));
  await assert.rejects(signed.current());
  const gate = new PluginReadGate(2, 8);
  const wait = Promise.withResolvers();
  const cancel = new AbortController();
  const batch = Array.from({ length: 10 }, () => gate.run(cancel.signal, () => wait.promise));
  await assert.rejects(
    gate.run(new AbortController().signal, async () => 1),
    (e) => e.code === "RATE_LIMITED",
  );
  cancel.abort();
  wait.resolve();
  assert.equal((await Promise.allSettled(batch)).filter((r) => r.status === "rejected").length, 8);
  await assert.rejects(
    gate.run(new AbortController().signal, async () => {
      throw Error();
    }),
  );
  assert.equal(await gate.run(new AbortController().signal, async () => 42), 42);
  console.log("Passed releases, seeding, signatures, corruption, concurrency, queued cancellation");
} finally {
  rmSync(temp, { recursive: true, force: true });
}
