import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  symlinkSync,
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
import { compileBox, inspectBundleAst } from "./plugin-build.mjs";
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
  for (const [args, expected] of [
    [["unknown-action", "sample"], /未知操作: unknown-action/],
    [["check"], /缺少必需的 slug/],
    [["new", "Bad Slug"], /slug 不合法: Bad Slug/],
  ]) {
    const result = spawnSync(process.execPath, [resolve("scripts/miniapp-cli.mjs"), ...args], {
      cwd: temp,
      encoding: "utf8",
    });
    assert.equal(result.status, 1, args.join(" "));
    assert.match(result.stderr, expected);
    assert.match(result.stderr, /用法:/);
  }
  const cacheDir = join(sample, ".cache");
  mkdirSync(join(cacheDir, "nested"), { recursive: true });
  writeFileSync(
    join(cacheDir, "nested", "cache.json"),
    '{"style":{"fontSize":23},"icon":"\\uD83C\\uDF75"}',
  );
  assert(existsSync(join(sample, ".forgejo", "workflows", "release.yml")));
  assert(
    readFileSync(join(sample, ".forgejo", "workflows", "release.yml")).equals(
      readFileSync("deploy/forgejo/release.yml"),
    ),
  );
  assert.equal(
    readFileSync(join(sample, ".gitignore"), "utf8"),
    "node_modules/\ndist/\n.cache/\n*.dddata\n*.sqlite\n*.jsonl\n*.csv\n",
  );
  inspectBundleAst("const obj = { fetch: () => 1 }; export default obj.fetch();", "safe-fetch.tsx");
  for (const [name, code] of [
    ["sendBeacon", 'navigator.sendBeacon("/x")'],
    ["indexed fetch", 'globalThis["fetch"]("/x")'],
    ["constructor", '(() => {}).constructor("return 1")()'],
    ["dynamic import", 'const load = () => import("./x")'],
  ]) {
    assert.throws(() => inspectBundleAst(code, `${name}.tsx`), /FORBIDDEN_API/);
  }
  const entry = join(sample, "index.tsx");
  const box = { dir: sample, sources: [entry], deps: [] };
  const starter = readFileSync(entry);
  writeFileSync(entry, "export default () => <div style={{fontSize: (16 satisfies number)}}/>");
  await assert.rejects(compileBox(box), /USE-TOKEN/);
  writeFileSync(entry, starter);
  const css = join(sample, "style.css");
  writeFileSync(css, "div{border:1px solid red}");
  await assert.rejects(compileBox(box), /USE-TOKEN/);
  writeFileSync(css, "div{border:var(--strokeWidthThin) solid CanvasText}");
  assert((await compileBox(box)).css.includes("solid CanvasText"));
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
  // Run the real CLI in a disposable workspace, with the same compiler and
  // declarations as the host. A positive control catches unrelated CLI failures.
  writeFileSync(join(sample, "manifest.json"), JSON.stringify(room));
  cpSync("tsconfig.base.json", join(temp, "tsconfig.base.json"));
  for (const path of [
    "node_modules",
    "packages/ui/node_modules",
    "packages/sdk/node_modules",
    "packages/contracts/node_modules",
    "packages/ui/dist",
    "packages/sdk/dist",
    "packages/contracts/dist",
  ]) {
    mkdirSync(join(temp, path, ".."), { recursive: true });
    symlinkSync(resolve(path), join(temp, path), "junction");
  }
  const cacheGuard = spawnSync(
    process.execPath,
    [resolve("scripts/miniapp-cli.mjs"), "guard", "sample"],
    { cwd: temp, encoding: "utf8" },
  );
  assert.equal(cacheGuard.status, 0, `${cacheGuard.stdout} ${cacheGuard.stderr}`);
  const packed = join(temp, "dist-plugins-pack", "sample", "sample.ddapp.json");
  const data = join(sample, "panel.json");
  const helper = join(sample, "panel.ts");
  writeFileSync(helper, 'export {default as panel} from "./panel.json"');
  const template = `import {panel} from "./panel";\n${starter.toString().replace("<h1 ", "<h1 style={panel.style} ")}`;
  const goodData =
    '{"style":{"color":"var(--colorNeutralForeground1)","fontSize":"var(--fontSizeBase300)"}}';
  function exercise(
    name,
    reason,
    setup = "",
    styles = "",
    json = goodData,
    expression = JSON.stringify(JSON.parse(goodData).style),
  ) {
    let page = Object.hasOwn(JSON.parse(json), "classes")
      ? template.replace('className="text-lg font-semibold"', "className={panel.classes}")
      : template;
    page = page.replace("style={panel.style}", `style={${expression}}`);
    rmSync(packed, { force: true });
    writeFileSync(entry, [setup, page].join("\n"));
    writeFileSync(css, styles);
    writeFileSync(data, json);
    const statuses = [];
    for (const [script, ...args] of [
      ["check-guards.mjs"],
      ["check-guards.mjs", "--miniapp", "sample"],
      ["miniapp-cli.mjs", "check", "sample"],
      ["miniapp-cli.mjs", "pack", "sample"],
    ]) {
      assert(!existsSync(packed));
      const result = spawnSync(process.execPath, [resolve("scripts", script), ...args], {
        cwd: temp,
        encoding: "utf8",
      });
      assert.equal(
        result.status,
        reason ? 1 : 0,
        `${name} ${script} ${result.stdout} ${result.stderr}`,
      );
      if (reason && script === "check-guards.mjs") assert.match(result.stderr, reason);
      assert.equal(existsSync(packed), !reason && args[0] === "pack");
      statuses.push(result.status);
    }
    console.log(
      name,
      "all/single/check/pack",
      statuses.join("/"),
      "packages",
      Number(existsSync(packed)),
    );
    if (!reason) {
      const bytes = readFileSync(packed);
      rmSync(packed);
      const bundle = JSON.parse(bytes);
      if (name === "computed token") assert.match(bundle.code, /--fui-font-size-300/);
      else assert.match(bundle.code, /fontSizeBase300/);
      if (name === "semantic layout") assert.match(bundle.css, /width:\s*27px/);
      if (name === "method tokens") assert.match(bundle.css, /font-size:\s*var\(--copy\)/);
      console.log(name, "SHA256", createHash("sha256").update(bytes).digest("hex"));
      return bytes;
    }
  }
  const keys = 'const KEYS=Object.freeze({size:"fontSize",tone:"color"} as const);';
  const arrayRule = (value) =>
    `${keys}const rules=[{[KEYS.size]:"${value}",color:"var(--colorBrandForeground1)"}] as const; const rule=rules[0];`;
  const boundRule = (value) =>
    `${keys}const {item:rule}={item:{[KEYS.tone]:"${value}",fontSize:"var(--fontSizeBase300)"}};`;
  const border = (value) =>
    `h1{--fui-color-brand-foreground-1:var(--colorBrandForeground1);border-inline-start:4px solid;-webkit-border-start-color:${value}}`;
  const emphasis = (value) =>
    `h1{--fui-color-brand-foreground-1:var(--colorBrandForeground1);text-emphasis-style:filled dot;-webkit-text-emphasis-color:${value}}`;
  const tone = "var(--fui-color-brand-foreground-1)";
  const controls = [
    ["readonly token", arrayRule("var(--fontSizeBase300)"), "", goodData, "rule"],
    ["destructured token", boundRule("var(--colorBrandForeground1)"), "", goodData, "rule"],
    ["border alias token", "", border(tone)],
    ["emphasis alias token", "", emphasis(tone)],
    [
      "Fluent",
      "",
      ":root{--size:var(--fontSizeBase300)}h1{font-size:var(--size);color:CanvasText}",
    ],
    [
      "semantic layout",
      "",
      '@property --gap{syntax:"<length>";inherits:false;initial-value:8px}h1{gap:var(--gap);padding:18px}',
      JSON.stringify({
        ...JSON.parse(goodData),
        classes:
          "text-sm text-foreground md:hover:[color:CanvasText] [width:27px] h-[32px] gap-[7px] p-[12px]",
        data: { size: 28, tone: "teal" },
      }),
    ],
    [
      "computed token",
      'const KEYS=Object.freeze({text:{size:"fontSize",tone:"color"}} as const); const rule={[KEYS.text.size]:"var(--fui-font-size-300)",[KEYS["text"].tone]:"var(--colorNeutralForeground1)"};',
      "h1{--fui-font-size-300:var(--fontSizeBase300)}",
      goodData,
      "rule",
    ],
    [
      "method tokens",
      'const s=document.body.style;const put=s.setProperty.bind(s,"font-size");put("var(--fontSizeBase300)");Element.prototype.setAttribute.call(document.body,"style","color:CanvasText");',
      ":root{--copy:var(--fontSizeBase300)}",
      JSON.stringify({
        ...JSON.parse(goodData),
        classes: "text-(length:--copy) bg-(--colorBrandBackground) rounded-(--borderRadiusMedium)",
      }),
    ],
  ];
  const positive = () => controls.map(([name, ...args]) => exercise(name, null, ...args));
  const before = positive();
  const nested = join(temp, "apps", "web", "src");
  mkdirSync(nested, { recursive: true });
  const workspaceData = join(nested, "theme.json");
  writeFileSync(workspaceData, '{"style":{"fontSize":23}}');
  const workspace = spawnSync(process.execPath, [resolve("scripts/check-guards.mjs")], {
    cwd: temp,
    encoding: "utf8",
  });
  assert.equal(workspace.status, 1);
  assert.match(workspace.stderr, /USE-TOKEN.*apps\/web\/src\/theme\.json/);
  rmSync(workspaceData);
  exercise("JSON size", /USE-TOKEN/, "", "", '{"style":{"fontSize":23}}');
  exercise("JSON color", /USE-TOKEN/, "", "", '{"style":{"color":"tomato"}}');
  exercise("JSON escape", /ZERO-EMOJI/, "", "", '{"style":{},"icon":"\\uD83C\\uDF75"}');
  exercise("CSS size", /USE-TOKEN/, "", ":root{--x:19px}h1{font-size:var(--x)}");
  exercise("CSS color", /USE-TOKEN/, "", "h1{--ink:salmon;color:var(--ink)}");
  exercise(
    "inline size",
    /USE-TOKEN/,
    'const view=<div style={{"--x":"19px",fontSize:"var(--x)"}}/>',
  );
  exercise(
    "inline color",
    /USE-TOKEN/,
    'const view=<div style={{"--x":"navy",color:"var(--x)"}}/>',
  );
  exercise("setProperty", /USE-TOKEN/, 'document.body.style["setProperty"]("font-size","21px")');
  exercise("setAttribute", /USE-TOKEN/, 'document.body["setAttribute"]("style","font-size:21px")');
  exercise("override", /USE-TOKEN/, 'document.body.style.setProperty("--fontSizeBase300","21px")');
  for (const [name, setup, style] of [
    ["typed size", "const view=<div style={{fontSize:18 satisfies number}}/>"],
    ["border shorthand", 'const view=<div style={{border:"1px solid red"}}/>'],
    ["const size", "const fontSize=18 as const; const view=<div style={{fontSize}}/>"],
    ["const color", 'const ink="rebeccapurple"; const view=<div style={{color:ink}}/>'],
    ["css border", "", "p{border-left:1px solid darkslategrey}"],
    ["css gradient", "", "p{background:linear-gradient(0deg,white,blue)}"],
    ["indexed write", 'document.body.style["fontSize"]="19px"'],
    ["arbitrary size", 'const view=<div className="[font-size:27px]"/>'],
    ["arbitrary color", 'const view=<div className="[color:tomato]"/>'],
    ["typed variable", 'const view=<div className="text-(length:--size)"/>', ":root{--size:29px}"],
    [
      "registered token",
      "",
      '@property --fui-font-size-300{syntax:"<length>";inherits:false;initial-value:31px}h1{font-size:var(--fui-font-size-300)}',
    ],
    [
      "computed size",
      'const KEYS={size:"fontSize"} as const;const view=<div style={{[KEYS.size]:"26px"}}/>',
    ],
    [
      "computed tone",
      'const KEYS={tone:"color"} as const;const view=<div style={{[KEYS.tone]:"teal"}}/>',
    ],
    ["explicit receiver", 'const s=document.body.style;s.setProperty.call(s,"font-size","24px")'],
    [
      "bound receiver",
      'const s=document.body.style;const fn=s.setProperty.bind(s);fn("font-size","25px")',
    ],
    ["compiled utility", 'const view=<div className="dark:hover:text-4xl"/>'],
  ])
    exercise(name, /USE-TOKEN/, setup, style);
  exercise(
    "JSON classes",
    /USE-TOKEN/,
    "",
    "",
    JSON.stringify({ ...JSON.parse(goodData), classes: "[font-size:28px] [color:indigo]" }),
  );
  for (const [name, setup] of [
    ["readonly index", arrayRule("26px")],
    ["local destructuring", boundRule("teal")],
    ["direct size", `${keys}const rule={[KEYS.size]:"26px",color:"var(--colorBrandForeground1)"}`],
    ["direct tone", `${keys}const rule={[KEYS.tone]:"teal",fontSize:"var(--fontSizeBase300)"}`],
  ])
    exercise(name, /USE-TOKEN/, setup, "", goodData, "rule");
  for (const [name, css] of [
    ["border alias", border("tomato")],
    ["emphasis alias", emphasis("teal")],
    [
      "standard border",
      border("tomato").replace("-webkit-border-start-color", "border-inline-start-color"),
    ],
    [
      "standard emphasis",
      emphasis("teal").replace("-webkit-text-emphasis-color", "text-emphasis-color"),
    ],
  ])
    exercise(name, /USE-TOKEN/, "", css);
  exercise("opaque style", /USE-TOKEN/, "", "", goodData, "panel.style");
  assert.deepEqual(positive(), before);

  // Compiled output may call methods named fetch on ordinary objects, while
  // global fetch/eval access and dynamic import stay rejected.
  const compileEntry = (source) => {
    writeFileSync(entry, source);
    return compileBox(box);
  };
  const allowedGlobals = await compileEntry(
    "const helper={fetch:()=>document.title}; export default function Room(){return <div>{helper.fetch()}</div>}",
  );
  assert(allowedGlobals.code.length > 0);
  for (const [name, source, pattern] of [
    [
      "bare fetch",
      'export default function Room(){fetch("https://example.test");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
    [
      "global fetch property",
      'export default function Room(){globalThis.fetch("https://example.test");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
    [
      "computed global fetch",
      'export default function Room(){globalThis["fetch"]("https://example.test");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
    [
      "computed window eval",
      'export default function Room(){window["eval"]("1");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
    [
      "window eval property",
      'export default function Room(){window.eval("1");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
    [
      "dynamic import",
      'export default async function Room(){await import("./panel");return <div/>}',
      /\[FORBIDDEN_API\]/,
    ],
  ])
    await assert.rejects(compileEntry(source), pattern, name);

  const wasmModule = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]);
  const wasmPath = join(sample, "main.wasm");
  const wasmManifest = JSON.stringify({
    ...room,
    wasiVersion: "preview1",
    permissions: {
      commands: [
        {
          id: "echo",
          module: "main.wasm",
          purpose: "Echo command",
          args: [],
          stdin: "none",
          stdout: "text",
          limits: { timeoutMs: 1000, memoryPages: 4 },
        },
      ],
    },
  });
  const sampleFiles = new Set([
    "package.json",
    "tsconfig.json",
    "LICENSE",
    "manifest.json",
    "index.tsx",
    "style.css",
    "main.wasm",
  ]);
  for (const name of readdirSync(sample))
    if (!sampleFiles.has(name)) rmSync(join(sample, name), { recursive: true, force: true });
  writeFileSync(entry, starter);
  writeFileSync(css, "div{border:var(--strokeWidthThin) solid CanvasText}");
  writeFileSync(join(sample, "manifest.json"), wasmManifest);
  writeFileSync(wasmPath, wasmModule);
  rmSync(packed, { force: true });
  const packedWasm = spawnSync(
    process.execPath,
    [resolve("scripts/miniapp-cli.mjs"), "pack", "sample"],
    { cwd: temp, encoding: "utf8" },
  );
  assert.equal(packedWasm.status, 0, `${packedWasm.stdout} ${packedWasm.stderr}`);
  const wasmBundle = JSON.parse(readFileSync(packed, "utf8"));
  assert.equal(wasmBundle.item.wasiVersion, "preview1");
  assert.equal(wasmBundle.item.wasmAssets.length, 1);
  assert.equal(wasmBundle.item.wasmAssets[0].path, "main.wasm");
  assert.equal(wasmBundle.item.wasmAssets[0].bytes, 8);
  assert.equal(wasmBundle.item.wasmAssets[0].wasmMaxPages, 0);
  assert.equal(wasmBundle.wasmAssets.length, 1);
  assert.equal(wasmBundle.wasmAssets[0].base64, wasmModule.toString("base64"));
  assert.equal(
    wasmBundle.wasmAssets[0].sha256,
    createHash("sha256").update(wasmModule).digest("hex"),
  );
  const bundleDto = {
    apiVersion: 1,
    slug: wasmBundle.item.slug,
    version: wasmBundle.item.version,
    bundleSha256: wasmBundle.item.bundleSha256,
    manifestSha256: wasmBundle.item.manifestSha256,
    entrySha256: wasmBundle.item.entrySha256,
    entryBytes: wasmBundle.item.entryBytes,
    cssSha256: wasmBundle.item.cssSha256,
    cssBytes: wasmBundle.item.cssBytes,
    wasmAssets: wasmBundle.wasmAssets,
    code: wasmBundle.code,
    css: wasmBundle.css,
  };
  await verifyBundle(wasmBundle.item, bundleDto);
  await assert.rejects(
    verifyBundle(wasmBundle.item, {
      ...bundleDto,
      wasmAssets: [
        {
          ...bundleDto.wasmAssets[0],
          base64: Buffer.from([1, 97, 115, 109, 1, 0, 0, 0]).toString("base64"),
        },
      ],
    }),
  );
  await assert.rejects(verifyBundle(wasmBundle.item, { ...bundleDto, code: `${bundleDto.code} ` }));
  await assert.rejects(
    verifyBundle(wasmBundle.item, {
      ...bundleDto,
      wasmAssets: [{ ...bundleDto.wasmAssets[0], wasmMaxPages: 1 }],
    }),
  );
  writeFileSync(wasmPath, Buffer.from([0, 97, 115, 109, 1, 0, 0, 0, 1]));
  rmSync(packed, { force: true });
  const tamperedWasm = spawnSync(
    process.execPath,
    [resolve("scripts/miniapp-cli.mjs"), "pack", "sample"],
    { cwd: temp, encoding: "utf8" },
  );
  assert.equal(tamperedWasm.status, 1);
  assert.match(tamperedWasm.stderr, /WASM 资源 main\.wasm/);
  assert(!existsSync(packed));
  rmSync(wasmPath, { force: true });
  writeFileSync(join(sample, "manifest.json"), JSON.stringify(room));

  // Mutate files after synchronous inspection, before esbuild's async onLoad.
  // Every link in the graph must still read from the original snapshot.
  const chain = ["index.tsx", "a.ts", "b.jsx", "c.js", "d.mjs", "e.cjs", "panel.json", "panel.css"];
  const files = chain.map((name) => join(sample, name));
  for (const [i, file] of files.slice(0, 6).entries())
    writeFileSync(file, `export { default } from "./${chain[i + 1]}"; import "./panel.css";`);
  writeFileSync(data, '{"label":"checked-value"}');
  writeFileSync(files.at(-1), ".checked{color:CanvasText}");
  const snapshot = compileBox({ ...box, sources: files });
  for (const file of files) writeFileSync(file, "unverified!");
  const result = await snapshot;
  assert.match(result.code, /checked-value/);
  assert.match(result.css, /\.checked/);
  assert.equal(result.inputs.filter((file) => files.includes(resolve(file))).length, files.length);
  for (const path of [
    "./package.json",
    "./tsconfig.json",
    "./README.md",
    "../outside.js",
    "./missing.json",
  ]) {
    writeFileSync(entry, `export {default} from "${path}"`);
    await assert.rejects(compileBox(box));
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
