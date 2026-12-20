import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { compileProject, verifyProject } from "./bin/daydream.mjs";
import { peers, validPeerManifest } from "./dist/peer.js";
import { verifyProgram } from "./dist/program.js";
import { selectSurface, surfaceFailures, windowPolicy } from "./dist/windows.js";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const sample = fileURLToPath(new URL("../examples/manual/", import.meta.url));
const read = (name) => JSON.parse(readFileSync(sample + name, "utf8"));

test("window policy matches shape and platform independently of width, retains fallbacks", () => {
  const r = {
    ...read("manifest.json").requirements,
    windowRules: [
      { platform: "windows", device: "desktop", windows: ["split", "window"], preferred: "window" },
      { platform: "web", device: "desktop", windows: ["fullscreen"] },
    ],
  };
  const full = { width: 1040, height: 800 };
  const env = {
    ...full,
    platform: "windows",
    device: "desktop",
    mode: "split",
    input: ["pointer"],
  };
  const spaces = { split: { width: 400, height: 500 }, fullscreen: full, window: full };
  assert.equal(selectSurface(r, env, spaces).mode, "window");
  assert.equal(selectSurface(r, env, spaces, "split").mode, "split");
  assert.equal(selectSurface(r, env, { ...spaces, window: undefined }).mode, "split");
  assert.equal(selectSurface(r, { ...env, platform: "web" }, spaces).mode, "fullscreen");
  assert.equal(selectSurface(r, { ...env, device: "phone" }, spaces).mode, "fullscreen");
  assert.equal(selectSurface(r, { ...env, device: "tablet" }, spaces).mode, "split");
  assert.equal(
    selectSurface(r, { ...env, device: "tablet", height: 1100 }, spaces).mode,
    "fullscreen",
  );
  assert.equal(selectSurface({ ...r, inputAny: ["touch", "pen"] }, env, spaces).mode, undefined);
  assert.deepEqual(
    surfaceFailures({ ...r, inputAny: ["touch", "pen"] }, { ...env, input: ["pen"], width: 150 }),
    ["SIZE"],
  );
  assert.deepEqual(windowPolicy(r, { ...env, device: "phone" }).allowed, ["fullscreen"]);
});

test("compile the standalone project, verify the whole combination and reject substitutions", async () => {
  const { pkg, report } = await compileProject(sample, web("esbuild"));
  assert.deepEqual(pkg, read("dream.json"));
  const { packageManifestDigest: digest } = read("dream.lock.json");
  assert.equal(report.packageManifestDigest, digest);
  await verifyProgram(pkg, digest);
  const clone = structuredClone(pkg);
  clone.layers.main.version = "0.2.0";
  await assert.rejects(verifyProgram(clone, digest), /PACKAGE_DIGEST_MISMATCH/);
  const edit = structuredClone(pkg);
  edit.layers.main.body = "YQ";
  await assert.rejects(verifyProgram(edit, digest), /LAYER_DIGEST_MISMATCH/);
  const leak = structuredClone(pkg);
  leak.layers.main.role = "cloud";
  await assert.rejects(verifyProgram(leak, digest), /INVALID_PACKAGE/);
});

test("assemble both frontends and a Rust module, verify every body and the lock", async () => {
  const radio = fileURLToPath(new URL("../examples/radio/", import.meta.url));
  const { pkg, report } = await compileProject(radio, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${radio}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${radio}dream.lock.json`, "utf8")));
  assert.equal(pkg.layers.player.kind, "wasm");
  assert.notEqual(pkg.layers.large.sha256, pkg.layers.regular.sha256);
  await verifyProgram(pkg, report.packageManifestDigest);
  pkg.layers.player.body = pkg.layers.large.body;
  await assert.rejects(verifyProgram(pkg, report.packageManifestDigest), /LAYER_DIGEST_MISMATCH/);
});

test("reject undeclared imports, indirect role crossing, opaque privacy and inconsistent lock", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "daydream-compiler-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const name of ["frontend", "shared", "cloud"]) mkdirSync(join(root, name));
  const put = (name, value) =>
    writeFileSync(join(root, name), typeof value === "string" ? value : JSON.stringify(value));
  const build = () => compileProject(root, web("esbuild"));
  const m = read("manifest.json");
  put("manifest.json", m);
  put("frontend/main.ts", "export {view} from '../shared/view.ts'");
  put("shared/view.ts", "export {view} from '../cloud/server.ts'");
  put("cloud/server.ts", "export function view(){return 42}");
  await assert.rejects(build(), /LAYER_DEPENDENCY_DENIED/);
  put("shared/view.ts", "export {readFile as view} from 'node:fs'");
  await assert.rejects(build(), /UNDECLARED_IMPORT/);
  put("shared/view.ts", "export function view(){return 42}");
  const rule = {
    platform: "windows",
    device: "desktop",
    windows: ["window", "split"],
    preferred: "split",
  };
  for (const windowRules of [
    [rule, rule],
    [{ ...rule, preferred: "fullscreen" }],
    [{ ...rule, device: "phone" }],
    [{ ...rule, platform: "other" }],
  ]) {
    put("manifest.json", { ...m, requirements: { ...m.requirements, windowRules } });
    await assert.rejects(build(), /WINDOW_RULES/);
  }
  put("manifest.json", { ...m, requirements: { ...m.requirements, windowRules: [rule] } });
  assert.deepEqual((await build()).pkg.requirements.windowRules, [rule]);
  const migration = {
    from: 1,
    to: 2,
    steps: [{ op: "booleanState", field: "read", target: "state" }],
  };
  for (const dataMigrations of [
    [migration, migration],
    [{ ...migration, to: 3 }],
    [{ ...migration, package: "a".repeat(64) }],
    [{ ...migration, steps: [{ op: "rename", field: "token", target: "title" }] }],
    [{ ...migration, steps: [{ op: "default", field: "value", value: {} }] }],
    [{ ...migration, steps: [{ op: "exec", field: "value", target: "title" }] }],
  ]) {
    put("manifest.json", { ...m, dataMigrations });
    await assert.rejects(build(), /INVALID_MIGRATION/);
  }
  put("manifest.json", { ...m, dataMigrations: [migration] });
  const signed = await build();
  await verifyProgram(signed.pkg, signed.report.packageManifestDigest);
  signed.pkg.dataMigrations[0].steps[0].target = "reviewState";
  await assert.rejects(
    verifyProgram(signed.pkg, signed.report.packageManifestDigest),
    /PACKAGE_DIGEST_MISMATCH/,
  );
  m.resources.push({
    id: "private",
    classification: "private",
    label: "文章",
    privacy: { purpose: "查看记录", revision: 1, contents: ["个人信息"] },
  });
  put("manifest.json", m);
  await assert.rejects(build(), /PRIVACY_DESCRIPTION_REQUIRED/);
  const pkg = read("dream.json");
  put("dream.json", pkg);
  put("dream.lock.json", read("dream.lock.json"));
  verifyProject(root);
  pkg.version = "1.0.1";
  put("dream.json", pkg);
  assert.throws(() => verifyProject(root), /PACKAGE_DIGEST_MISMATCH/);
});

test("frontend-only private databases and folders reproduce without a guest backend", async () => {
  const dir = fileURLToPath(new URL("../examples/keepsake/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  assert.equal(report.packageManifestDigest, verifyProject(dir).packageManifestDigest);
  assert.deepEqual(
    Object.values(pkg.layers).map((x) => x.role),
    ["frontend", "frontend"],
  );
  assert.deepEqual(
    pkg.resources.map((r) => r.kind),
    ["database", "database", "folder", "folder"],
  );
  assert(
    pkg.resources.every((r) => r.classification === "private" && r.privacy.contents.length > 0),
  );
});

test("approved peers reuse the same signed player action and cannot declare a forwarding route", async () => {
  const pkgs = {};
  for (const folder of ["conductor", "radio", "report"]) {
    const root = fileURLToPath(new URL(`../examples/${folder}/`, import.meta.url));
    const { pkg, report } = await compileProject(root, web("esbuild"));
    assert.deepEqual(pkg, JSON.parse(readFileSync(join(root, "dream.json"), "utf8")));
    assert.equal(report.packageManifestDigest, verifyProject(root).packageManifestDigest);
    await verifyProgram(pkg, report.packageManifestDigest);
    pkgs[folder] = pkg;
  }
  const { conductor, radio, report } = pkgs;
  assert.ok(conductor.layers.main.imports.includes("report.show"));
  assert.deepEqual(
    radio.actions.filter((a) => a.audience.includes("dream")).map((a) => a.name),
    ["music.status"],
  );
  assert.deepEqual(peers.discover({ name: "music.status" }), {
    name: "dream.discover",
    version: 1,
    input: { name: "music.status" },
  });
  assert.deepEqual(peers.invoke("report", {}, "fileRef").input, {
    id: "report",
    input: {},
    file: "fileRef",
  });
  assert.deepEqual(peers.file("report").input, { id: "report" });
  report.layers.main.imports = ["music.status"];
  assert.equal(validPeerManifest(report), false);
  conductor.layers.main.imports = ["dream.file"];
  assert.equal(validPeerManifest(conductor), false);
  radio.layers.player.imports = ["report.show"];
  assert.equal(validPeerManifest(radio), false);
});
