import assert from "node:assert/strict";
import "./record-contract.test.mjs";
import "./room.test.mjs";
import {
  globSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bindings } from "./bin/bindings.mjs";
import { compileProject, verifyProject } from "./bin/daydream.mjs";
import { checkCommand, protectedCommand } from "./dist/business-commands.js";
import { businessSession } from "./dist/business-session.js";
import { encryption } from "./dist/e2ee.js";
import { mls, recordCache, sync } from "./dist/guest.js";
import { bindHost } from "./dist/host.js";
import {
  localPolicySource,
  presentBusiness,
  projectFields,
  resolveBusiness,
} from "./dist/local-business.js";
import { validModuleServices } from "./dist/module-services.js";
import { peers, validPeerManifest } from "./dist/peer.js";
import { verifyProgram } from "./dist/program.js";
import {
  hostRequirements,
  selectSurface,
  surfaceFailures,
  validWindowRules,
  windowPolicy,
} from "./dist/windows.js";

const web = createRequire(new URL("../../apps/web/package.json", import.meta.url));
const sample = fileURLToPath(new URL("../fixtures/programs/manual/", import.meta.url));
const read = (name) => JSON.parse(readFileSync(sample + name, "utf8"));

test("the compiler and verifier reject project files that also belong to another directory", async (t) => {
  const temp = mkdtempSync(join(tmpdir(), "daydream-input-"));
  t.after(() => rmSync(temp, { recursive: true, force: true }));
  const project = join(temp, "kit");
  mkdirSync(project);
  const manifest = join(temp, "manifest.json");
  writeFileSync(manifest, JSON.stringify(read("manifest.json")));
  linkSync(manifest, join(project, "manifest.json"));
  await assert.rejects(compileProject(project, web("esbuild")), /INVALID_SOURCE_PATH/);
  linkSync(manifest, join(project, "dream.json"));
  assert.throws(() => verifyProject(project), /INVALID_SOURCE_PATH/);
});

test("bundled guest modules use remapped paths and match their source packages", () => {
  const root = fileURLToPath(new URL("../fixtures/programs/", import.meta.url));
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

test("host matrix narrows dimensions and controls exactly the declared combinations", () => {
  const base = read("manifest.json").requirements;
  const rule = {
    platform: "web",
    backend: "browser",
    device: "desktop",
    windows: ["fullscreen"],
    required: ["fileRead"],
    orientation: ["landscape"],
    inputAny: ["pointer"],
    minWidth: 760,
    preferredWidth: 900,
  };
  const config = { ...base, onlyDeclaredHosts: true, optional: ["fileRead"], windowRules: [rule] };
  assert.equal(validWindowRules(config), true);
  const env = { platform: rule.platform, backend: rule.backend, device: rule.device };
  const resolved = hostRequirements(config, env);
  assert.deepEqual(resolved.required, ["fileRead"]);
  assert.deepEqual(resolved.optional, []);
  assert.deepEqual(config.optional, ["fileRead"]);
  assert.equal(resolved.minWidth, 760);
  assert.deepEqual(windowPolicy(config, { ...env, backend: "remote" }).allowed, []);
  assert.deepEqual(windowPolicy(config, env).allowed, ["fullscreen"]);
  for (const override of [
    { backend: null },
    { backend: "native" },
    { preferredWidth: 759 },
    { minWidth: 1.1 },
    { required: ["undeclared"] },
    { orientation: ["landscape", "landscape"] },
    { windows: ["window"], device: "phone" },
    { extra: true },
  ]) {
    assert.equal(validWindowRules({ ...config, windowRules: [{ ...rule, ...override }] }), false);
  }
  assert.equal(validWindowRules({ ...config, windowRules: [] }), false);
  assert.equal(validWindowRules({ ...config, windowRules: [rule, rule] }), false);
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
  const radio = fileURLToPath(new URL("../fixtures/programs/radio/", import.meta.url));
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
  const dir = fileURLToPath(new URL("../fixtures/programs/compass/", import.meta.url));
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
  const dir = fileURLToPath(new URL("../fixtures/programs/pulse/", import.meta.url));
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
  const dir = fileURLToPath(new URL("../fixtures/programs/relay/", import.meta.url));
  const { pkg, report } = await compileProject(dir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${dir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${dir}dream.lock.json`, "utf8")));
  for (const [name, source] of [
    ["notebook", "notes/local/notes.wasm"],
    ["issuer", "points/cloud/points.wasm"],
  ]) {
    const original = readFileSync(new URL(`../fixtures/programs/${source}`, import.meta.url));
    assert.equal(pkg.layers[name].body, original.toString("base64url"));
  }
  const digest = report.packageManifestDigest;
  await assert.rejects(verifyProgram(pkg, digest), /INVALID_PACKAGE/);
  const { body: _body, ...descriptor } = pkg.layers.issuer;
  pkg.layers.issuer = descriptor;
  await verifyProgram(pkg, digest);
  pkg.layers.issuer.sha256 = pkg.layers.notebook.sha256;
  await assert.rejects(verifyProgram(pkg, digest), /PACKAGE_DIGEST_MISMATCH/);

  const brief = await import("../fixtures/programs/relay/frontend/brief.ts");
  assert.deepEqual(pkg.layers.brief.allow, ["notes.list", "points.claim"]);
  const viewState = { lines: ["yesterday", "today"] };
  assert.equal(brief.connect().call.name, "notes.list");
  assert.equal(brief.interact("claim", viewState).call.name, "visit.checkIn");
  assert.equal(brief.interact("save", viewState).call, undefined);
  assert.match(brief.view(viewState).text, /today/);
  assert.doesNotMatch(brief.view(viewState).text, /yesterday/);
  const ui = await import("../fixtures/programs/relay/frontend/main.ts");
  assert.equal(ui.connect().call.name, "notes.list");
  const note = "local note";
  const state = { lines: [note], revision: 7, notice: "" };
  const { call } = ui.interact("claim", state, {}, "unsaved draft");
  assert.deepEqual(call, { name: "visit.checkIn", version: 1, input: {} });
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
  const standard = await import("../fixtures/programs/radio/frontend/regular.ts");
  const large = await import("../fixtures/programs/radio/frontend/large.ts");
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

test("local JS rules accept only canonical intent, scope and projection data", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "daydream-policy-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const src = new URL("../fixtures/programs/clipboard/", import.meta.url);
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
    { routes: [] },
    {
      routes: [
        {
          intent: "chat.read",
          operation: "secure.messages.send",
          input: { $: "" },
          display: "all",
        },
      ],
    },
    {
      routes: [
        { intent: "records.request", operation: "records.request", input: {}, display: "all" },
      ],
    },
    {
      routes: [
        {
          intent: "journal.view",
          operation: "records.request",
          input: { resource: "unknown", operation: { kind: "get" } },
          display: "all",
        },
      ],
    },
    {
      routes: [
        {
          intent: "sample.paste",
          operation: "clipboard.read",
          input: { format: "text" },
          display: ["format", "format"],
        },
      ],
    },
    {
      routes: [
        {
          intent: "sample.paste",
          operation: "clipboard.read",
          input: { format: "text" },
          display: "all",
          forward: true,
        },
      ],
    },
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
  const dir = fileURLToPath(new URL("../fixtures/programs/keepsake/", import.meta.url));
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
    const root = fileURLToPath(new URL(`../fixtures/programs/${folder}/`, import.meta.url));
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
  put("local/bridge.policy.json", {
    routes: [
      {
        intent: "journal.view",
        operation: "records.request",
        input: { resource: "diary", operation: { kind: "get", object: { $: "object" } } },
        display: ["value"],
      },
    ],
  });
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
          "用户信息",
          "用于优化体验",
          "业务需要",
          "TODO",
          "https://example.invalid",
          "旅行日记",
        ].map((x) => ({ ...valid, purpose: x })),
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
    readFileSync(new URL("../fixtures/programs/scan/manifest.json", import.meta.url), "utf8"),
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
  const dir = fileURLToPath(new URL("../fixtures/programs/compass/", import.meta.url));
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
  const satchelDir = fileURLToPath(new URL("../fixtures/programs/satchel/", import.meta.url));
  const { pkg, report } = await compileProject(satchelDir, web("esbuild"));
  assert.deepEqual(pkg, JSON.parse(readFileSync(`${satchelDir}dream.json`, "utf8")));
  assert.deepEqual(report, JSON.parse(readFileSync(`${satchelDir}dream.lock.json`, "utf8")));
  assert.equal(report.packageManifestDigest, verifyProject(satchelDir).packageManifestDigest);
  await verifyProgram(pkg, report.packageManifestDigest);

  const ui = await import("../fixtures/programs/satchel/frontend/main.ts");
  const selected = ui.interact("use.privatePlain", {});
  const writeCall = ui.interact("put", selected.state, {}, "secret-note").call;
  assert.equal(writeCall.name, "bag.privatePlain.commit");
  assert.equal(Object.hasOwn(writeCall.input, "operation"), false);
  const issued = await resolveBusiness(pkg, "main", writeCall, async () =>
    assert.fail("no WASM required"),
  );
  assert.equal(issued.module, "bridge");
  assert.deepEqual(issued.call, {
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

// Execute only bundled, versioned fixtures in these ABI tests. Production
// guests run in a metered VM or the browser backend's dedicated worker.
function localWasm(pkg, invocations = []) {
  return async (id, payload) => {
    invocations.push([id, payload.phase]);
    const bytes = Buffer.from(pkg.layers[id].body, "base64url");
    const { instance } = await WebAssembly.instantiate(bytes, {});
    const { memory, ddh_input, ddh_invoke } = instance.exports;
    const raw = new TextEncoder().encode(JSON.stringify(payload));
    const pointer = ddh_input(raw.byteLength);
    new Uint8Array(memory.buffer, pointer, raw.length).set(raw);
    const result = ddh_invoke();
    const start = Number(result >> 32n);
    const size = Number(result & 0xffffffffn);
    return JSON.parse(new TextDecoder().decode(new Uint8Array(memory.buffer, start, size)));
  };
}
function examplePackage(name) {
  return JSON.parse(
    readFileSync(new URL(`../fixtures/programs/${name}/dream.json`, import.meta.url), "utf8"),
  );
}
const intent = (name, input = {}) => ({ name, version: 1, input });

test("the record-cache and readOwn guides dispatch through a signed local policy", async () => {
  const guide = (name) => {
    const text = readFileSync(new URL(`./${name}.md`, import.meta.url), "utf8");
    return [...text.matchAll(/```json\s+([\s\S]*?)```/g)].map((m) => JSON.parse(m[1]));
  };
  const execute = async () => assert.fail("the guide uses local business rules");
  const p = examplePackage("points");
  const [action, own] = guide("read-own");
  const [cache] = guide("record-cache");
  p.resources = ["prefs", "journal"].map((id) => ({
    id,
    access: "owner",
    location: "cloud",
    kind: "database",
    classification: "ordinary",
    encrypted: false,
    schema: { kv: true },
  }));
  p.layers.reader = p.layers.issuer;
  p.layers.bridge.requires = { reader: p.layers.reader.interface };
  p.layers.main.allow = [action.name];
  p.actions = [action];
  const routes = [...own.routes, ...cache.routes];
  p.layers.bridge.body = Buffer.from(localPolicySource({ routes }, p)).toString("base64url");
  const dispatch = (name, input) => resolveBusiness(p, "main", intent(name, input), execute);
  assert.deepEqual((await dispatch("theme.load")).call, recordCache.get("prefs", "accent"));
  assert.deepEqual((await dispatch("theme.clear")).call, recordCache.clear("prefs"));
  assert.deepEqual((await dispatch("progress.create", { page: 3 })).call.input.operation.actions, [
    { kind: "kvSet", key: "page", value: 3 },
  ]);
  const read = await dispatch("progress.show");
  assert.equal(read.call.name, "reading.progress");
  const value = { progress: 3, internal: "omit" };
  assert.deepEqual(
    await presentBusiness(p, "main", intent("progress.show"), read, value, execute),
    {
      progress: 3,
    },
  );
  await assert.rejects(dispatch("reading.progress"), /OPERATION_DENIED/);
  await assert.rejects(dispatch("records.request"), /OPERATION_DENIED/);
});

test("only actual local execution can issue a specific cloud request and select the display", async () => {
  for (const [name, module] of [
    ["points", "bridge"],
    ["relay", "notebook"],
  ]) {
    const pkg = examplePackage(name);
    const history = [];
    const execute = localWasm(pkg, history);
    const event = intent("visit.checkIn");
    const tx = await resolveBusiness(pkg, "main", event, execute);
    assert.equal(tx.module, module);
    assert.deepEqual(tx.call, intent("points.claim"));
    assert.equal(protectedCommand("callFunction", {}), true);
    const rpc = {
      source: "main",
      name: "points.claim",
      actionVersion: 1,
      input: {},
      request: crypto.randomUUID(),
    };
    const steps = new Map();
    const verify = (input) => checkCommand(pkg, "main", tx, "callFunction", input, steps);
    for (const changed of [
      { source: "other" },
      { name: "other" },
      { actionVersion: 2 },
      { input: { amount: 9000 } },
    ])
      assert.throws(() => verify({ ...rpc, ...changed }), /OPERATION_DENIED/);
    verify(rpc);
    assert.throws(() => verify({ ...rpc, request: crypto.randomUUID() }), /OPERATION_DENIED/);
    const display = await presentBusiness(
      pkg,
      "main",
      event,
      tx,
      { balance: 10, awarded: true, internal: 55 },
      execute,
    );
    assert.deepEqual(display, { balance: 10, awarded: true });
    assert.deepEqual(
      history,
      name === "relay"
        ? [
            [module, "dispatch"],
            [module, "present"],
          ]
        : [],
    );
    await assert.rejects(
      resolveBusiness(pkg, "main", intent("points.claim"), execute),
      /OPERATION_DENIED/,
    );
    if (name === "relay") {
      await assert.rejects(
        resolveBusiness(pkg, "main", intent("visit.checkIn", { unexpected: 4 }), execute),
        /OPERATION_DENIED/,
      );
      await assert.rejects(
        resolveBusiness(pkg, "main", event, async () => ({ call: intent("other") })),
        /OPERATION_DENIED/,
      );
    }
    pkg.layers[module].requires = {};
    await assert.rejects(resolveBusiness(pkg, "main", event, execute), /MODULE_UNDECLARED/);
  }
});
test("pulse requests microphone processing before a bound check and load", async () => {
  const pkg = examplePackage("pulse");
  const execute = localWasm(pkg);
  const tx = await resolveBusiness(pkg, "main", intent("meter.begin"), execute);
  assert.deepEqual(tx.call, intent("capture.process", { device: "microphone", background: false }));
  const steps = new Map();
  const probe = { source: "main", processor: "meter", device: "microphone", background: false };
  function check(captureProbe) {
    checkCommand(pkg, "main", tx, "check", { captureProbe }, steps);
  }
  const load = () =>
    checkCommand(
      pkg,
      "main",
      tx,
      "local",
      {
        method: "compute",
        operation: "compute.load",
        input: { mode: "session", module: "meter" },
        processing: probe,
      },
      steps,
    );
  assert.throws(load, /OPERATION_DENIED/);
  for (const altered of [
    { processor: "other" },
    { device: "screen" },
    { source: "other" },
    { background: true },
  ])
    assert.throws(() => check({ ...probe, ...altered }), /OPERATION_DENIED/);
  check(probe);
  load();
  assert.throws(load, /OPERATION_DENIED/);
  await assert.rejects(
    resolveBusiness(pkg, "main", intent("capture.process", probe), execute),
    /OPERATION_DENIED/,
  );
  pkg.layers.meter.intents[0].scope = "camera";
  await assert.rejects(
    resolveBusiness(pkg, "main", intent("meter.begin"), execute),
    /MODULE_UNDECLARED/,
  );
});
test("a diary display can include the complete text while the local layer controls the read", async () => {
  const pkg = examplePackage("keepsake");
  const execute = async () => assert.fail("unexpected WASM");
  const open = intent("open.journal", { resource: "cycle", operation: { kind: "remove" } });
  const tx = await resolveBusiness(pkg, "main", open, execute);
  assert.equal(tx.call.input.resource, "journal");
  assert.equal(tx.call.input.operation.kind, "get");
  const data = { ...tx.call.input, request: crypto.randomUUID(), method: "resource" };
  const steps = new Map();
  assert.throws(
    () => checkCommand(pkg, "main", tx, "local", { ...data, resource: "cycle" }, steps),
    /OPERATION_DENIED/,
  );
  checkCommand(pkg, "main", tx, "local", data, steps);
  const raw = { revision: "1", value: "今天的旅行日记，完整正文。", location: "private" };
  assert.deepEqual(await presentBusiness(pkg, "main", open, tx, raw, execute), {
    revision: "1",
    value: raw.value,
  });
  const store = intent("store.journal", { text: raw.value, parent: "1" });
  const write = await resolveBusiness(pkg, "main", store, execute);
  assert.deepEqual(await presentBusiness(pkg, "main", store, write, raw, execute), {
    revision: "1",
  });
  const canonical = localPolicySource(
    {
      routes: [
        {
          intent: "show.title",
          operation: "records.request",
          input: tx.call.input,
          display: ["title"],
        },
      ],
    },
    pkg,
  );
  pkg.layers.bridge.body = Buffer.from(canonical).toString("base64url");
  const title = intent("show.title");
  const summary = await resolveBusiness(pkg, "main", title, execute);
  assert.deepEqual(
    await presentBusiness(pkg, "main", title, summary, { ...raw, title: "旅行" }, execute),
    { title: "旅行" },
  );
});
test("source backend chooses the approved month and the target returns only its summary", async () => {
  const source = examplePackage("conductor");
  const target = examplePackage("report");
  const invoke = localWasm(target);
  const tx = await resolveBusiness(
    source,
    "main",
    intent("assistant.summary", { id: "grant", month: 11 }),
    invoke,
  );
  assert.deepEqual(tx.call.input, { id: "grant", input: { month: 12 } });
  const steps = new Map();
  const peer = (id, input) =>
    checkCommand(
      source,
      "main",
      tx,
      "peer",
      { op: "invoke", from: { layer: "main" }, id, input },
      steps,
    );
  assert.throws(() => peer("other", { month: 12 }), /OPERATION_DENIED/);
  assert.throws(() => peer("grant", { month: 11 }), /OPERATION_DENIED/);
  peer("grant", { month: 12 });
  const seeded = await invoke("summary", { ...intent("report.sample"), state: {} });
  const summary = await invoke("summary", {
    ...intent("report.month", tx.call.input.input),
    state: seeded.state,
  });
  assert.deepEqual(summary, { value: { count: 2, total: 25 } });
  const refused = await invoke("summary", {
    ...intent("report.month", { month: 11 }),
    state: seeded.state,
  });
  assert.deepEqual(refused, { error: "MONTH_DENIED" });
  const altered = structuredClone(target);
  altered.requirements.offline = "verified";
  await assert.rejects(verifyProgram(altered, "unused"), /INVALID_LOCAL_STATE/);
});

test("the attached hotel client relays only intent and backend presentation", async () => {
  const seen = [];
  let live = true;
  const session = businessSession(
    async (command, data) => {
      seen.push({ command, ...data });
      if (data.method === "dispatch")
        return { module: "bridge", ticket: "once", call: intent("points.claim") };
      if (data.method === "present") return { value: { balance: data.value.balance } };
      return { cancelled: true };
    },
    {
      dream: "d",
      digest: "h",
      epoch: 7,
      version: "1",
      hostSdkVersion: "5",
      secret: "password",
      dreamCall: "old",
    },
    { session: "session", channel: "view" },
    () => live,
  );
  const issued = await session.dispatch({
    ...intent("visit.checkIn"),
    ticket: "forged",
    module: "other",
  });
  assert.equal(issued.ticket, "once");
  assert.deepEqual(seen[0].intent, intent("visit.checkIn"));
  for (const field of ["ticket", "secret", "dreamCall", "module"]) assert.ok(!(field in seen[0]));
  assert.deepEqual(await session.present(issued.ticket, { balance: 4, hidden: true }), {
    balance: 4,
  });
  assert.deepEqual(await session.cancel("unused"), { cancelled: true });
  assert.deepEqual(
    seen.map((v) => v.method),
    ["dispatch", "present", "cancel"],
  );
  assert.ok(
    seen.every(
      (v) =>
        v.command === "local" && v.session === "session" && v.channel === "view" && v.epoch === 7,
    ),
  );
  live = false;
  await assert.rejects(session.dispatch(intent("visit.checkIn")), /SESSION_CLOSED/);
  assert.equal(seen.length, 3);
});
test("continuous events respect the executing module's display choice", async () => {
  const media = await resolveBusiness(
    examplePackage("capture"),
    "main",
    intent("share.camera", { background: false }),
    assert.fail,
  );
  assert.deepEqual(
    projectFields(media.events, {
      session: "s",
      device: "camera",
      bytesBase64: "secret",
      mime: "private",
    }),
    { session: "s", device: "camera" },
  );
  const watch = await resolveBusiness(
    examplePackage("location"),
    "main",
    intent("journey.foreground"),
    assert.fail,
  );
  const packet = { watch: "w", fix: { latitude: 20, longitude: 30 } };
  assert.deepEqual(projectFields(watch.events, packet), {});
  assert.deepEqual(projectFields("all", packet), packet);
  assert.throws(() => projectFields(["prototype"], packet), /INVALID_OUTPUT/);
});
test("template expansion is bounded before creating the request", async () => {
  const p = examplePackage("keepsake");
  const route = {
    intent: "journal.multiply",
    operation: "records.request",
    input: {
      resource: "journal",
      operation: {
        kind: "put",
        value: [{ $: "text" }, { $: "text" }, { $: "text" }, { $: "text" }],
      },
    },
    display: [],
  };
  p.layers.bridge.body = Buffer.from(localPolicySource({ routes: [route] }, p)).toString(
    "base64url",
  );
  await assert.rejects(
    resolveBusiness(p, "main", intent(route.intent, { text: "a".repeat(22000) }), assert.fail),
    /INPUT_LIMIT/,
  );
});
test("managed outbox exposes retry metadata and local completion only", async () => {
  const ref = crypto.randomUUID();
  const id = crypto.randomUUID();
  const item = { id, attachment: true };
  const calls = [];
  let reply = { ref, access: "send", expires: 42, managerAvailable: false };
  const api = encryption({
    async secure(name, input) {
      calls.push({ name, input });
      return reply;
    },
  });
  assert.equal((await api.sessions.open("outbox", "send")).managerAvailable, false);
  reply = { pending: [item, { id: crypto.randomUUID(), attachment: false }] };
  assert.deepEqual(await api.messages.pending(ref), reply);
  for (const completed of [false, true]) {
    reply = { completed };
    assert.deepEqual(await api.messages.discard(ref, id), reply);
  }
  await assert.rejects(api.messages.pending("invalid"), /OPERATION_DENIED/);
  await assert.rejects(
    api.messages.discard(ref, "00000000-0000-0000-0000-000000000000"),
    /OPERATION_DENIED/,
  );
  assert.deepEqual(calls, [
    { name: "sessions.open", input: { purpose: "outbox", access: "send" } },
    { name: "messages.pending", input: { ref } },
    { name: "messages.discard", input: { ref, id } },
    { name: "messages.discard", input: { ref, id } },
  ]);
  for (const invalid of [
    { pending: [item, item] },
    { pending: [{ id, attachment: 1 }] },
    { pending: [{ ...item, text: "private" }] },
    { pending: [{ ...item, fileId: id }] },
    { pending: [], key: "private" },
    { pending: Array.from({ length: 33 }, () => ({ id: crypto.randomUUID(), attachment: false })) },
  ]) {
    reply = invalid;
    await assert.rejects(api.messages.pending(ref), /INVALID_OUTPUT/);
  }
  for (const invalid of [
    { completed: true, stored: true },
    { completed: 1 },
    { id, sequence: "1" },
  ]) {
    reply = invalid;
    await assert.rejects(api.messages.discard(ref, id), /INVALID_OUTPUT/);
  }
});

test("managed outbox is unavailable to a bare frontend or closed or isolated launch", async () => {
  const ref = crypto.randomUUID();
  const id = crypto.randomUUID();
  const setup = (protectedHost) =>
    bindHost(
      { dream: "test", sdk: 5 },
      {},
      assert.fail,
      assert.fail,
      assert.fail,
      () => {},
      protectedHost,
    );
  const denied = async (host, reason) => {
    const { messages } = encryption(host.bridge);
    await assert.rejects(messages.pending(ref), reason);
    await assert.rejects(messages.discard(ref, id), reason);
  };
  const bare = setup();
  await denied(bare, /E2EE_UNAVAILABLE/);
  bare.close();
  const host = setup({
    async request(name) {
      assert.equal(name, "messages.read");
      return { text: "private" };
    },
    dispose() {},
  });
  await encryption(host.bridge).messages.read(ref, id);
  await denied(host, /PRIVATE_SESSION/);
  host.close();
  await denied(host, /CLOSED/);
});

test("managed outbox requires a declared local sender for both business and service calls", async () => {
  const ref = crypto.randomUUID();
  const id = crypto.randomUUID();
  for (const [operation, args] of [
    ["secure.messages.pending", { ref }],
    ["secure.messages.discard", { ref, id }],
  ]) {
    const p = examplePackage("points");
    const layer = p.layers.bridge;
    const route = { intent: "chat.manage", operation, input: { $: "request" }, display: "all" };
    layer.body = Buffer.from(localPolicySource({ routes: [route] }, p)).toString("base64url");
    layer.secure = ["send"];
    p.layers.sibling = { ...layer };
    const dispatch = (input) =>
      resolveBusiness(p, "main", intent(route.intent, { request: input }), assert.fail);
    assert.deepEqual(await dispatch(args), { module: "bridge", call: intent(operation, args) });
    await assert.rejects(
      resolveBusiness(p, "main", intent(operation, args), assert.fail),
      /OPERATION_DENIED/,
    );
    for (const bad of [
      {},
      { ...args, ref: "invalid" },
      { ...args, fileId: id },
      args.id ? { ref } : { ref, id },
    ])
      await assert.rejects(dispatch(bad), /MODULE_UNDECLARED/);
    layer.secure = ["read", "members", "media"];
    await assert.rejects(dispatch(args), /MODULE_UNDECLARED/);
    const action = "chat.manage";
    const rule = { source: "main", action, operation, scope: "", purpose: "管理本机待送消息" };
    Object.assign(layer, { kind: "wasm", services: [rule] });
    p.layers.main.allow.push(action);
    p.actions.push({
      layer: "bridge",
      name: action,
      risk: "low",
      permission: "compute",
      audience: ["ui"],
    });
    assert.equal(validModuleServices(p), false);
    layer.secure = ["send"];
    assert.equal(validModuleServices(p), true);
    rule.scope = "send";
    assert.equal(validModuleServices(p), false);
    rule.scope = "";
    layer.role = "frontend";
    assert.equal(validModuleServices(p), false);
  }
});

test("each local module requires its own flag for each protected messaging action", async () => {
  const p = examplePackage("points");
  const source = localPolicySource(
    {
      routes: [
        {
          intent: "chat.read",
          operation: "secure.mls.fetch",
          input: { route: "mail" },
          display: ["items"],
        },
      ],
    },
    p,
  );
  p.layers.bridge.body = Buffer.from(source).toString("base64url");
  p.layers.bridge.secure = ["send", "members"];
  p.layers.other = { ...p.layers.bridge, secure: ["read"] };
  await assert.rejects(
    resolveBusiness(p, "main", intent("chat.read"), assert.fail),
    /MODULE_UNDECLARED/,
  );
  p.layers.bridge.secure = ["read"];
  const tx = await resolveBusiness(p, "main", intent("chat.read"), assert.fail);
  assert.equal(tx.module, "bridge");
  assert.equal(tx.call.name, "secure.mls.fetch");
});
