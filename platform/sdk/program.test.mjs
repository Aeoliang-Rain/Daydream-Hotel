import assert from "node:assert/strict";
import { globSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bindings } from "./bin/bindings.mjs";
import { compileProject, verifyProject } from "./bin/daydream.mjs";
import { mls, recordCache, sync } from "./dist/guest.js";
import { peers, validPeerManifest } from "./dist/peer.js";
import { verifyProgram } from "./dist/program.js";
import { selectSurface, surfaceFailures, windowPolicy } from "./dist/windows.js";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const sample = fileURLToPath(new URL("../examples/manual/", import.meta.url));
const read = (name) => JSON.parse(readFileSync(sample + name, "utf8"));

test("bundled guest modules use remapped paths and match their source packages", () => {
  const root = fileURLToPath(new URL("../examples/", import.meta.url));
  const paths = globSync("*/{cloud,local}/*.wasm", { cwd: root });
  assert.ok(paths.length > 0);
  for (const path of paths) {
    const bytes = readFileSync(join(root, path));
    assert.doesNotMatch(
      bytes.toString("latin1"),
      /[a-z]:\\|\/(?:users|home)\/|\/\.(?:[a-z0-9_-]*workspace)/i,
      path,
    );
    const project = path.split(/[\\/]/)[0];
    const pkg = JSON.parse(readFileSync(join(root, project, "dream.json"), "utf8"));
    assert.ok(
      Object.values(pkg.layers).some((layer) => layer.body === bytes.toString("base64url")),
      path,
    );
  }
});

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
  await assert.rejects(verifyProgram(leak, digest), /LOCAL_BACKEND_REQUIRED|INVALID_PACKAGE/);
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

test("only a declared module, source, action and operation may request a host service", async () => {
  const dir = fileURLToPath(new URL("../examples/compass/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  await verifyProgram(pkg, report.packageManifestDigest);
  for (const mutate of [
    (m) => {
      m.layers.compass.services[1].scope = "other";
    },
    (m) => {
      m.layers.compass.services[0].operation = "admin";
    },
    (m) => {
      m.layers.compass.services[0].purpose = "   ";
    },
    (m) => {
      m.layers.compass.services[0].source = "alternative";
    },
    (m) => {
      m.layers.compass.services[0].action = "compute.step";
    },
    (m) => {
      m.layers.compass.services.push(m.layers.compass.services[0]);
    },
    (m) => {
      m.layers.compass.secure = [];
    },
    (m) => {
      m.actions[0].audience.push("ai");
    },
    (m) => {
      m.connections[0].layers = ["other"];
    },
  ]) {
    const bad = structuredClone(pkg);
    mutate(bad);
    await assert.rejects(verifyProgram(bad, report.packageManifestDigest), /INVALID_MODULE_ACCESS/);
  }
});

test("pulse binds the media processor to the signed local action and UI", async () => {
  const dir = fileURLToPath(new URL("../examples/pulse/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  await verifyProgram(pkg, report.packageManifestDigest);
  for (const change of [
    (p) => {
      p.capture[0].processor.layer = "main";
    },
    (p) => {
      p.capture[0].processor.action = "other.action";
    },
    (p) => {
      p.capture[0].processor.purpose = "";
    },
    (p) => {
      p.layers.main.allow = [];
    },
    (p) => {
      p.actions[0].input.debug = "string";
    },
  ]) {
    const altered = structuredClone(pkg);
    change(altered);
    await assert.rejects(verifyProgram(altered, report.packageManifestDigest), /INVALID_CAPTURE/);
  }
  const legacy = structuredClone(pkg);
  const { processor: _processor, ...plain } = legacy.capture[0];
  legacy.capture[0] = plain;
  await assert.rejects(
    verifyProgram(legacy, report.packageManifestDigest),
    /PACKAGE_DIGEST_MISMATCH/,
  );
});

test("relay keeps device notes out of hotel calls and binds both modules to one package", async () => {
  const dir = fileURLToPath(new URL("../examples/relay/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  for (const [name, source] of [
    ["notebook", "notes/local/notes.wasm"],
    ["issuer", "points/cloud/points.wasm"],
  ]) {
    const original = readFileSync(new URL(`../examples/${source}`, import.meta.url));
    assert.equal(pkg.layers[name].body, original.toString("base64url"));
  }
  const digest = report.packageManifestDigest;
  await assert.rejects(verifyProgram(pkg, digest), /INVALID_PACKAGE/);
  const { body: _body, ...descriptor } = pkg.layers.issuer;
  pkg.layers.issuer = descriptor;
  await verifyProgram(pkg, digest);
  pkg.layers.issuer.sha256 = pkg.layers.notebook.sha256;
  await assert.rejects(verifyProgram(pkg, digest), /PACKAGE_DIGEST_MISMATCH/);

  const brief = await import("../examples/relay/frontend/brief.ts");
  assert.deepEqual(pkg.layers.brief.allow, ["notes.list", "points.claim"]);
  const viewState = { lines: ["yesterday", "today"] };
  assert.equal(brief.connect().call.name, "notes.list");
  assert.equal(brief.interact("claim", viewState).call.name, "points.claim");
  assert.equal(brief.interact("save", viewState).call, undefined);
  assert.match(brief.view(viewState).text, /today/);
  assert.doesNotMatch(brief.view(viewState).text, /yesterday/);
  const ui = await import("../examples/relay/frontend/main.ts");
  assert.equal(ui.connect().call.name, "notes.list");
  const note = "local note";
  const state = { lines: [note], revision: 7, notice: "" };
  const { call } = ui.interact("claim", state, {}, "unsaved draft");
  assert.deepEqual(call, { name: "points.claim", version: 1, input: {} });
  const stamp = { day: "2026-01-02", balance: 20, amount: 10, awarded: true };
  const after = ui.receive({ name: call.name, value: stamp }, state).state;
  assert.deepEqual(after, { ...state, stamp });
  assert.equal(ui.view(after).input.revision, 7);
  assert.deepEqual(ui.interact("remove-0", after).call.input, { index: 0, revision: 7 });
  const next = { name: "notes.remove", revision: 8, value: { lines: [], notice: "" } };
  assert.deepEqual(ui.receive(next, after).state, { ...next.value, revision: 8, stamp });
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
  for (const target of [
    "@daydream/sdk/agent",
    "@daydream/sdk/guest/../agent",
    "@daydream/sdk/client",
  ]) {
    put("shared/view.ts", `export * from "${target}"`);
    await assert.rejects(build(), /UNDECLARED_IMPORT/);
  }
  put(
    "shared/view.ts",
    'import {compute} from "@daydream/sdk/guest";export function view(){return compute.status()}',
  );
  const guest = await build();
  assert.match(guest.report.guestSdk["compute.js"], /^[a-f0-9]{64}$/);
  assert.equal(guest.report.guestSdk["agent.js"], undefined);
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

test("radio reports observed playback in both layouts, including a rejected start", async () => {
  const standard = await import("../examples/radio/frontend/regular.ts");
  const large = await import("../examples/radio/frontend/large.ts");
  const requested = { playing: true, plays: 1 };
  const failed = { playback: { playing: false, plays: 0 } };
  assert.equal(standard.view(requested, failed).actions[0].id, "play");
  assert.match(standard.view(requested, failed).text, /已暂停.*0/);
  assert.equal(large.view(requested, failed).title, "已暂停");
  const actual = { playback: { playing: true, plays: 2 } };
  assert.equal(large.view(failed.playback, actual).title, "正在播放");
  assert.match(standard.view(failed.playback, actual).text, /正在播放.*2/);
  assert.equal(standard.view(requested).actions[0].id, "pause");
});

test("local forwarding policies accept declared data only and never become executable modules", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "daydream-policy-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const src = new URL("../examples/clipboard/", import.meta.url);
  for (const dir of ["frontend", "local"]) mkdirSync(join(root, dir));
  const put = (name, bytes) => writeFileSync(join(root, name), bytes);
  const read = (name) => readFileSync(new URL(name, src), "utf8");
  const m = JSON.parse(read("manifest.json"));
  put("manifest.json", JSON.stringify(m));
  put("frontend/main.ts", read("frontend/main.ts"));
  const entry = m.entries.bridge.entry;
  put(entry, read(entry));
  const build = () => compileProject(root, web("esbuild"));
  const { pkg } = await build();
  assert.deepEqual(pkg, JSON.parse(read("dream.json")));
  for (const data of [
    null,
    [],
    {},
    { operations: [] },
    { operations: ["A", "A"] },
    { operations: ["A".repeat(65)] },
    { operations: ["bad name"] },
    { operations: ["records.request"] },
    { operations: ["records.request"], resources: ["unknown"] },
    { operations: ["clipboard.read"], source: "extra" },
  ]) {
    put(entry, JSON.stringify(data));
    await assert.rejects(build(), /INVALID_LOCAL_POLICY/);
  }
  put(entry, "{");
  await assert.rejects(build(), /INVALID_LOCAL_POLICY/);
  put(entry, read(entry));
  m.entries.bridge.interface = 2;
  m.entries.main.requires.bridge = 2;
  put("manifest.json", JSON.stringify(m));
  await assert.rejects(build(), /INVALID_LOCAL_POLICY/);
  m.entries.bridge.interface = m.entries.main.requires.bridge = 1;
  m.entries.bridge.entry = "local/bridge.js";
  put("local/bridge.js", "export function connect() {return {ready:true}}");
  put("manifest.json", JSON.stringify(m));
  await assert.rejects(build(), /INVALID_MODULE/);
});

test("private databases and folders require a local backend layer", async () => {
  const dir = fileURLToPath(new URL("../examples/keepsake/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  assert.equal(report.packageManifestDigest, verifyProject(dir).packageManifestDigest);
  assert.deepEqual(
    Object.values(pkg.layers)
      .map((x) => x.role)
      .sort(),
    ["frontend", "frontend", "local"],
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

test("privacy declarations checked during both compilation and verification of imported packages", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "daydream-scope-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "frontend"));
  mkdirSync(join(root, "local"));
  const put = (name, value) =>
    writeFileSync(join(root, name), typeof value === "string" ? value : JSON.stringify(value));
  put("frontend/main.ts", "export function view(){return {title:'test',text:'',actions:[]}}");
  put("local/bridge.policy.json", { operations: ["records.request"], resources: ["diary"] });
  const m = read("manifest.json");
  m.entries.main.entry = "frontend/main.ts";
  m.entries.main.requires = { bridge: 1 };
  m.entries.bridge = {
    role: "local",
    version: "0.1.0",
    interface: 1,
    requires: {},
    entry: "local/bridge.policy.json",
  };
  const purpose = "查阅独立日记";
  const valid = { revision: 1, purpose, contents: ["日记正文", "填写日期"] };
  for (const location of ["cloud", "local"])
    for (const kind of ["database", "folder"]) {
      const resource = {
        location,
        kind,
        classification: "ordinary",
        access: "owner",
        id: "diary",
        label: "旅行日记",
        encrypted: false,
      };
      m.resources = [resource];
      put("manifest.json", m);
      const { pkg: built } = await compileProject(root, web("esbuild"));
      resource.classification = "private";
      for (const privacy of [
        undefined,
        { purpose, revision: 1 },
        ...[
          "",
          "  ",
          "用户信息",
          "私人数据",
          "???",
          "用于优化体验",
          "owner_email",
          "sample@demo.invalid",
          "1234567890",
        ].map((x) => ({ ...valid, contents: [x] })),
      ]) {
        resource.privacy = privacy;
        put("manifest.json", m);
        await assert.rejects(compileProject(root, web("esbuild")), /PRIVACY_DESCRIPTION_REQUIRED/);
        const pkg = structuredClone(read("dream.json"));
        pkg.layers = built.layers;
        pkg.resources = m.resources;
        put("dream.json", pkg);
        put("dream.lock.json", read("dream.lock.json"));
        assert.throws(() => verifyProject(root), /PRIVACY_DESCRIPTION_REQUIRED/);
        await assert.rejects(verifyProgram(pkg, "unused"), /PRIVACY_DESCRIPTION_REQUIRED/);
      }
      resource.privacy = valid;
      put("manifest.json", m);
      const { pkg, report } = await compileProject(root, web("esbuild"));
      await verifyProgram(pkg, report.packageManifestDigest);
      assert.deepEqual(pkg.resources[0].privacy, valid);
      resource.verification = { mode: "each" };
      const rejects = async () => {
        put("manifest.json", m);
        await assert.rejects(compileProject(root, web("esbuild")), /INVALID_VAULT_POLICY/);
        await assert.rejects(
          verifyProgram({ ...pkg, resources: [resource] }, "unused"),
          /INVALID_VAULT_POLICY/,
        );
      };
      await rejects();
      resource.encrypted = true;
      if (location !== "local" || kind !== "database") {
        await rejects();
        continue;
      }
      for (const verification of [
        null,
        {},
        { mode: "each", idleSeconds: 0 },
        { mode: "timed", maxSeconds: 86401 },
        { mode: "timed", idleSeconds: 301 },
        { mode: "timed", idleSeconds: null },
        { mode: "timed", idleSeconds: 0 },
        { mode: "timed", maxSeconds: 0.5 },
      ]) {
        resource.verification = verification;
        await rejects();
      }
      for (const verification of [
        { mode: "each" },
        { mode: "timed" },
        { mode: "timed", idleSeconds: 120, maxSeconds: 600 },
      ]) {
        resource.verification = verification;
        put("manifest.json", m);
        const { pkg: compiled, report: meta } = await compileProject(root, web("esbuild"));
        await verifyProgram(compiled, meta.packageManifestDigest);
        assert.deepEqual(compiled.resources[0].verification, verification);
      }
    }
});

test("binding generator uses declared actions, keeps audience limits and rejects unsafe identifiers", async () => {
  const source = JSON.parse(
    readFileSync(new URL("../examples/scan/manifest.json", import.meta.url), "utf8"),
  );
  const artifact = bindings(source);
  assert.deepEqual(bindings(structuredClone(source)), artifact);
  assert.equal(JSON.parse(artifact["actions.json"]).protocolVersion, 5);
  const load = async (m) => {
    const { outputFiles } = await web("esbuild").build({
      stdin: { contents: bindings(m)["bindings.ts"], loader: "ts" },
      write: false,
      format: "esm",
    });
    return import(
      `data:text/javascript;base64,${Buffer.from(outputFiles[0].contents).toString("base64")}`
    );
  };
  const api = await load(source);
  assert.deepEqual(api.request("scan.step", {}), {
    call: { name: "scan.step", input: {}, version: 1 },
  });
  assert.throws(() => api.request("scan.begin", { file: true }), /INVALID_INPUT/);
  assert.throws(() => api.request("scan.step", { file: "x" }), /INVALID_INPUT/);
  const privateAction = structuredClone(source);
  privateAction.actions[0].audience = ["dream"];
  assert.throws(() => api.request("other", {}), /OPERATION_DENIED/);
  const restricted = await load(privateAction);
  assert.throws(() => restricted.request("scan.begin", { file: "" }), /OPERATION_DENIED/);
  for (const change of [
    { name: 'unsafe"code' },
    { name: "constructor" },
    { name: "scan.cancel" },
    { errors: ["bad#tag"] },
    { permission: "x\\ny" },
    { input: { bad: "prototype" } },
    { input: { "field:bad": "string" } },
  ]) {
    const m = structuredClone(source);
    Object.assign(m.actions[0], change);
    assert.throws(() => bindings(m), /INVALID_ACTION_CONTRACT/);
  }
  const all = structuredClone(source);
  all.actions[0].input = {
    type: "strings",
    score: "number",
    size: "integer",
    valid: "boolean",
    "new-key": "string",
  };
  const typed = await load(all);
  const input = { type: ["x"], score: 0.5, size: 0, valid: true, "new-key": "a" };
  assert.equal(typed.request("scan.begin", input).call.version, 1);
  for (const change of [
    { score: Number.POSITIVE_INFINITY },
    { size: Number.MAX_SAFE_INTEGER + 1 },
    { valid: 0 },
    { type: [0] },
  ])
    assert.throws(() => typed.request("scan.begin", { ...input, ...change }), /INVALID_INPUT/);
});

test("offline snapshot requests cannot supply another account, TTL, generation or writes", () => {
  assert.deepEqual(recordCache.get("prefs", "accent"), {
    name: "records.request",
    version: 1,
    input: { resource: "prefs", operation: { kind: "cacheGet", key: "accent" } },
  });
  assert.deepEqual(recordCache.clear("prefs").input, {
    resource: "prefs",
    operation: { kind: "cacheClear" },
  });
});

test("SEC-28: local module without secure flags cannot borrow sibling module's secure flags", async () => {
  const dir = fileURLToPath(new URL("../examples/compass/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  const dual = structuredClone(pkg);
  // Add sibling local module `modB` with empty `secure` declaring `secure.messages.read`.
  dual.layers.modB = {
    role: "local",
    version: "0.1.0",
    kind: "js",
    interface: 1,
    requires: {},
    secure: [],
    sha256: dual.layers.compass.sha256,
    body: dual.layers.compass.body,
    services: [
      {
        source: "main",
        action: "check.impersonate",
        operation: "secure.messages.read",
        scope: "",
        purpose: "尝试借用兄弟模块密文权限",
      },
    ],
  };
  dual.layers.main.requires.modB = 1;
  dual.layers.main.allow.push("check.impersonate");
  dual.actions.push({
    name: "check.impersonate",
    layer: "modB",
    version: 1,
    audience: ["ui"],
    permission: "compute",
    sideEffect: "none",
    risk: "low",
    input: {},
    output: {},
    idempotent: true,
    cancelable: true,
    errors: [],
    timeoutMs: 1000,
    maxCalls: 1,
  });
  await assert.rejects(verifyProgram(dual, report.packageManifestDigest), /INVALID_MODULE_ACCESS/);
});

test("REQ-04: satchel privatePlain write uses kvSet action and compiles cleanly", async () => {
  const satchelDir = fileURLToPath(new URL("../examples/satchel/", import.meta.url));
  const { pkg, report } = await compileProject(satchelDir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${satchelDir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${satchelDir}dream.lock.json`, "utf8")));
  assert.equal(report.packageManifestDigest, verifyProject(satchelDir).packageManifestDigest);
  await verifyProgram(pkg, report.packageManifestDigest);

  const ui = await import("../examples/satchel/frontend/main.ts");
  const selected = ui.interact("use.privatePlain", {});
  const writeCall = ui.interact("put", selected.state, {}, "secret-note").call;
  assert.deepEqual(writeCall, {
    name: "records.request",
    version: 1,
    input: {
      resource: "privatePlain",
      operation: {
        kind: "commit",
        actions: [
          {
            kind: "kvSet",
            key: "b9ac75d3-8bb8-4637-b814-84b62f53aa01",
            value: { text: "secret-note" },
            overwrite: true,
          },
        ],
      },
    },
  });
});

test("REQ-09: guest SDK exports portable mls and sync request builders", async (t) => {
  const gid = "11111111-1111-4111-8111-111111111111";
  assert.deepEqual(mls.ensureKeyPackages(true), {
    name: "secure.mls.ensureKeyPackages",
    version: 1,
    input: { force: true },
  });
  assert.deepEqual(mls.exportSnapshotKey(gid, 4), {
    name: "secure.mls.exportSnapshotKey",
    version: 1,
    input: { groupId: gid, epoch: 4 },
  });
  assert.deepEqual(mls.encrypt(gid, "hi", "aad-1"), {
    name: "secure.mls.encrypt",
    version: 1,
    input: { groupId: gid, text: "hi", aad: "aad-1" },
  });
  assert.deepEqual(sync.pull("privatePlain"), {
    name: "records.request",
    version: 1,
    input: { resource: "privatePlain", operation: { kind: "syncPull" } },
  });
  assert.deepEqual(sync.readCached("privatePlain", false), {
    name: "records.request",
    version: 1,
    input: { resource: "privatePlain", operation: { kind: "syncCachedRead", authorize: false } },
  });

  // Verify dream compiler bundles mls and sync imports from @daydream/sdk/guest
  const root = mkdtempSync(join(tmpdir(), "daydream-guest-mls-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "frontend"));
  writeFileSync(join(root, "manifest.json"), JSON.stringify(read("manifest.json")));
  writeFileSync(
    join(root, "frontend/main.ts"),
    'import { mls, sync } from "@daydream/sdk/guest"; export function view(){return {title:"t",text:"",actions:[]}} export function interact(){return {call:mls.exportSnapshotKey("11111111-1111-4111-8111-111111111111",1)}} export const p=sync.pull("d");',
  );
  const built = await compileProject(root, web("esbuild"));
  assert.match(built.report.guestSdk["mls-guest.js"], /^[a-f0-9]{64}$/);
  assert.match(built.report.guestSdk["sync-guest.js"], /^[a-f0-9]{64}$/);
});
