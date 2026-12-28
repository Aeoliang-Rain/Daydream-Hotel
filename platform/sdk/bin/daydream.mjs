#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
// Project sources are inputs to an isolated, fixed compiler. Never import
// project configs, plugins or npm scripts into this process.
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { validBackground } from "../dist/background.js";
import { validCapture } from "../dist/capture.js";
import { validClipboard } from "../dist/clipboard.js";
import { validDataMigrations } from "../dist/data-rules.js";
import { validLocation } from "../dist/location.js";
import { validMembers } from "../dist/members.js";
import { validModuleServices } from "../dist/module-services.js";
import { validPeerManifest } from "../dist/peer.js";
import { validResourcePrivacy, validVerification } from "../dist/privacy-declaration.js";
import { validOwnRead } from "../dist/program.js";

const digest = (b) => createHash("sha256").update(b).digest("hex");
const version = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;
function demand(ok, reason) {
  if (!ok) throw Error(reason);
}
function sorted(v) {
  if (Array.isArray(v)) return v.map(sorted);
  if (!v || typeof v !== "object") return v;
  return Object.fromEntries(
    Object.keys(v)
      .sort()
      .map((k) => [k, sorted(v[k])]),
  );
}
function summary(pkg) {
  const layers = Object.fromEntries(
    Object.entries(pkg.layers).map(([k, { body, ...meta }]) => [k, meta]),
  );
  return digest(JSON.stringify(sorted({ ...pkg, layers })));
}
function readProject(root, path) {
  demand(
    /^[a-zA-Z][a-zA-Z0-9._/-]{0,199}$/.test(path) &&
      path.split("/").every((p) => p !== "" && p !== "." && p !== ".."),
    "INVALID_SOURCE_PATH",
  );
  const full = resolve(root, path);
  demand(
    !relative(root, full).startsWith(`..${sep}`) &&
      full === realpathSync(full) &&
      !lstatSync(full).isSymbolicLink(),
    "INVALID_SOURCE_PATH",
  );
  const meta = statSync(full);
  demand(meta.isFile() && meta.size > 0 && meta.size <= 384 * 1024, "INVALID_SOURCE_SIZE");
  const bytes = readFileSync(full);
  demand(bytes.byteLength === meta.size, "SOURCE_CHANGED");
  return bytes;
}
// A policy is data. Local host services still check their own per-call grants.
// Keep this canonical representation in sync with the isolated signing worker.
const [policyPrefix, policySuffix] = readFileSync(
  new URL("./local-policy.js.in", import.meta.url),
  "utf8",
)
  .replaceAll("\r\n", "\n")
  .trim()
  .split("__POLICY__");
function parsePolicy(text) {
  try {
    return JSON.parse(text);
  } catch {
    demand(false, "INVALID_LOCAL_POLICY");
  }
}
function policyBytes(policy, manifest) {
  demand(policy && typeof policy === "object" && !Array.isArray(policy), "INVALID_LOCAL_POLICY");
  const { operations, resources = [], ...rest } = policy;
  const names = (items) =>
    Array.isArray(items) &&
    items.length <= 64 &&
    new Set(items).size === items.length &&
    items.every(
      (name) =>
        typeof name === "string" &&
        name.length <= 64 &&
        name
          .split(".")
          .every(
            (part) =>
              /^[A-Za-z][A-Za-z0-9_-]*$/.test(part) &&
              part !== "constructor" &&
              part !== "prototype",
          ),
    );
  demand(
    Object.keys(rest).length === 0 &&
      names(operations) &&
      operations.length > 0 &&
      names(resources) &&
      operations.includes("records.request") === resources.length > 0 &&
      resources.every((id) => manifest.resources?.some((item) => item.id === id)),
    "INVALID_LOCAL_POLICY",
  );
  return Buffer.from(policyPrefix + JSON.stringify([operations, resources]) + policySuffix);
}
function checkPolicy(bytes, manifest) {
  const body = bytes.toString("utf8");
  demand(body.startsWith(policyPrefix) && body.endsWith(policySuffix), "INVALID_LOCAL_POLICY");
  const data = parsePolicy(body.slice(policyPrefix.length, -policySuffix.length));
  demand(Array.isArray(data) && data.length === 2, "INVALID_LOCAL_POLICY");
  const [operations, resources] = data;
  demand(policyBytes({ operations, resources }, manifest).equals(bytes), "INVALID_LOCAL_POLICY");
}
function describe(pkg) {
  demand(
    pkg.format === "daydream.dream/1" &&
      pkg.protocolVersion === 5 &&
      pkg.sdk === 5 &&
      pkg.manifestVersion === 1,
    "UNSUPPORTED_FORMAT",
  );
  demand(
    Object.keys(pkg.layers).length >= 1 && Object.keys(pkg.layers).length <= 10,
    "INVALID_LAYERS",
  );
  let policySeen = false;
  for (const [layerId, layer] of Object.entries(pkg.layers)) {
    demand(
      ["frontend", "local", "cloud"].includes(layer.role) && ["js", "wasm"].includes(layer.kind),
      "INVALID_LAYER",
    );
    demand(!layer.secure?.length || layer.role === "local", "LAYER_DEPENDENCY_DENIED");
    const bytes = Buffer.from(layer.body, "base64url");
    demand(
      bytes.toString("base64url") === layer.body && digest(bytes) === layer.sha256,
      "LAYER_DIGEST_MISMATCH",
    );
    if (layer.kind === "js" && layer.role !== "frontend") {
      demand(layer.role === "local", "CLOUD_WASM_REQUIRED");
      demand(
        !policySeen &&
          layer.interface === 1 &&
          !layer.services?.length &&
          !pkg.actions.some((a) => a.layer === layerId) &&
          Object.values(pkg.layers).some((l) => l.role === "frontend" && l.requires[layerId] === 1),
        "INVALID_LOCAL_POLICY",
      );
      policySeen = true;
      checkPolicy(bytes, pkg);
    }
    for (const [id, n] of Object.entries(layer.requires)) {
      const target = pkg.layers[id];
      demand(
        target?.interface === n &&
          ((layer.role === "frontend" && target.role === "local") ||
            (layer.role === "local" && target.role === "cloud")),
        "LAYER_DEPENDENCY_DENIED",
      );
    }
  }
  demand(validModuleServices(pkg), "INVALID_MODULE_ACCESS");
  demand(validOwnRead(pkg), "INVALID_FUNCTION");
  demand(
    validMembers(pkg) && !pkg.actions.some((a) => a.name.startsWith("members.")),
    "INVALID_MEMBERS",
  );
  demand(
    validClipboard(pkg) && !pkg.actions.some((a) => a.name.startsWith("clipboard.")),
    "INVALID_CLIPBOARD",
  );
  demand(
    validBackground(pkg) && !pkg.actions.some((a) => a.name.startsWith("background.")),
    "INVALID_BACKGROUND",
  );
  demand(
    validCapture(pkg) && !pkg.actions.some((a) => a.name.startsWith("capture.")),
    "INVALID_CAPTURE",
  );
  demand(
    validLocation(pkg) && !pkg.actions.some((a) => a.name.startsWith("location.")),
    "INVALID_LOCATION",
  );
  demand(validPeerManifest(pkg), "INVALID_DELEGATION");
  demand(validDataMigrations(pkg.dataMigrations), "INVALID_MIGRATION");
  demand(
    !pkg.actions.some((a) => a.name === "content.request" || a.name.startsWith("compute.")),
    "INVALID_ACTION",
  );
  const ids = new Set();
  const { offline, localState, windowRules = [], platforms, devices, windows } = pkg.requirements;
  const shapes = new Set();
  demand(Array.isArray(windowRules) && windowRules.length <= 9, "WINDOW_RULES");
  for (const rule of windowRules) {
    demand(
      rule &&
        Object.keys(rule).every((k) => ["device", "platform", "windows", "preferred"].includes(k)),
      "WINDOW_RULES",
    );
    const { platform, device, windows: modes, preferred } = rule;
    const key = [platform, device].join("/");
    demand(
      !shapes.has(key) &&
        ["android", "windows", "web"].includes(platform) &&
        ["phone", "tablet", "desktop"].includes(device) &&
        platforms.includes(platform) &&
        devices.includes(device) &&
        Array.isArray(modes) &&
        modes.length > 0 &&
        modes.length === new Set(modes).size &&
        modes.every(
          (mode) =>
            windows.includes(mode) &&
            (mode === "fullscreen" ||
              (mode === "window" && device === "desktop") ||
              (mode === "split" && device !== "phone")),
        ) &&
        (preferred === undefined || modes.includes(preferred)),
      "WINDOW_RULES",
    );
    shapes.add(key);
  }
  demand(
    offline === undefined || ["online", "verified", "unlimited"].includes(offline),
    "OFFLINE_POLICY",
  );
  if (localState !== undefined) {
    demand(
      typeof localState === "string" &&
        Object.values(pkg.layers).filter((layer) => layer.role === "local").length === 1 &&
        pkg.resources.some(
          (r) =>
            r.id === localState &&
            r.location === "local" &&
            r.kind === "database" &&
            ["ordinary", "private"].includes(r.classification) &&
            r.access === "owner" &&
            r.encrypted === false,
        ),
      "INVALID_LOCAL_STATE",
    );
  }
  for (const r of pkg.resources) {
    demand(!ids.has(r.id), "DUPLICATE_RESOURCE");
    ids.add(r.id);
    demand(validVerification(r), "INVALID_VAULT_POLICY");
    demand(validResourcePrivacy(r), "PRIVACY_DESCRIPTION_REQUIRED");
  }
  const layers = Object.values(pkg.layers);
  const hasLocal = layers.filter((layer) => layer.role === "local").length >= 1;
  const needsPermission =
    layers.some(
      (layer) => layer.role === "cloud" || layer.secure?.length || layer.imports?.length,
    ) ||
    pkg.resources.length > 0 ||
    (pkg.connections?.length ?? 0) > 0 ||
    (pkg.notifications?.length ?? 0) > 0 ||
    (pkg.clipboard?.length ?? 0) > 0 ||
    (pkg.members?.length ?? 0) > 0 ||
    (pkg.location?.length ?? 0) > 0 ||
    (pkg.capture?.length ?? 0) > 0 ||
    (pkg.background?.length ?? 0) > 0 ||
    pkg.requirements.required.length > 0 ||
    pkg.requirements.optional.length > 0 ||
    pkg.actions.some((a) => a.permission !== "navigate");
  demand(!needsPermission || hasLocal, "LOCAL_BACKEND_REQUIRED");
  const size = Buffer.byteLength(JSON.stringify(pkg));
  demand(size <= 768 * 1024, "PACKAGE_TOO_LARGE");
  return {
    packageManifestDigest: summary(pkg),
    bytes: size,
    layers: Object.fromEntries(Object.entries(pkg.layers).map(([k, v]) => [k, v.sha256])),
  };
}
export async function compileProject(project, compiler, rustInput) {
  const root = realpathSync(project);
  const { entries, ...manifest } = JSON.parse(readProject(root, "manifest.json").toString("utf8"));
  const sources = new Map();
  const helpers = new Map();
  let total = 0;
  const read = (p) => {
    if (!sources.has(p)) {
      demand(sources.size < 128, "SOURCE_LIMIT");
      const bytes = readProject(root, p);
      total += bytes.byteLength;
      demand(total <= 4 * 1024 * 1024, "SOURCE_LIMIT");
      sources.set(p, bytes);
    }
    return sources.get(p);
  };
  demand(compiler.version === "0.25.12", "UNPINNED_COMPILER");
  const layers = Object.create(null);
  demand(Object.keys(entries).length > 0 && Object.keys(entries).length <= 10, "INVALID_LAYERS");
  for (const [id, { entry, ...meta }] of Object.entries(entries)) {
    demand(
      /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(id) && id !== "constructor" && id !== "prototype",
      "INVALID_LAYER_ID",
    );
    demand(
      ["frontend", "local", "cloud"].includes(meta.role) && entry.startsWith(`${meta.role}/`),
      "LAYER_DEPENDENCY_DENIED",
    );
    let bytes;
    const kind = entry.endsWith(".wasm") ? (rustInput ? "rust" : "wasm") : "js";
    if (kind === "rust") {
      demand(meta.role === "local" || meta.role === "cloud", "INVALID_LAYER");
      bytes = rustInput(id, entry, read);
      demand(
        Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 384 * 1024,
        "INVALID_SOURCE_SIZE",
      );
    } else if (kind === "wasm") {
      bytes = read(entry);
      demand(meta.role !== "frontend" && WebAssembly.validate(bytes), "INVALID_WASM");
      const module = new WebAssembly.Module(bytes);
      demand(WebAssembly.Module.imports(module).length === 0, "IMPORT_DENIED");
      const types = new Map(
        WebAssembly.Module.exports(module).map(({ name, kind }) => [name, kind]),
      );
      demand(
        types.get("memory") === "memory" &&
          types.get("ddh_input") === "function" &&
          types.get("ddh_invoke") === "function",
        "INVALID_MODULE",
      );
    } else if (entry.endsWith(".policy.json") && meta.role === "local") {
      bytes = policyBytes(parsePolicy(read(entry).toString("utf8")), manifest);
    } else {
      demand(
        meta.role === "frontend",
        `INVALID_MODULE: ${id} (${meta.role}) requires Wasm or local .policy.json`,
      );
      const output = await compiler.build({
        absWorkingDir: root,
        entryPoints: [entry],
        write: false,
        platform: "neutral",
        bundle: true,
        format: "iife",
        globalName: "Dream",
        target: "es2020",
        charset: "utf8",
        sourcemap: false,
        tsconfigRaw: {},
        logLevel: "silent",
        legalComments: "inline",
        treeShaking: true,
        plugins: [
          {
            name: "project",
            setup(policy) {
              policy.onResolve({ filter: /.*/ }, (args) => {
                if (args.kind === "entry-point") return { path: entry, namespace: "project" };
                if (args.namespace === "guest") {
                  demand(
                    args.kind === "import-statement" &&
                      /^\.\/(?:program|compute|background|capture|clipboard|members|attachment-access|record-cache|mls-guest|sync-guest|module-services|location|peer|push|network|data-rules|privacy-declaration)\.js$/.test(
                        args.path,
                      ),
                    "UNDECLARED_IMPORT",
                  );
                  return { path: args.path.slice(2), namespace: "guest" };
                }
                if (args.kind === "import-statement" && args.path === "@daydream/sdk/guest") {
                  demand(meta.role === "frontend", "LAYER_DEPENDENCY_DENIED");
                  return { path: "guest.js", namespace: "guest" };
                }
                demand(
                  args.kind === "import-statement" && /^\.{1,2}\//.test(args.path),
                  "UNDECLARED_IMPORT",
                );
                const path = posix.normalize(posix.join(posix.dirname(args.importer), args.path));
                const layer = args.importer.split("/")[0];
                demand(
                  path.startsWith("shared/") || path.startsWith(`${layer}/`),
                  "LAYER_DEPENDENCY_DENIED",
                );
                return { path, namespace: "project" };
              });
              policy.onLoad({ filter: /.*/, namespace: "guest" }, ({ path }) => {
                const contents = readFileSync(new URL(`../dist/${path}`, import.meta.url));
                helpers.set(path, digest(contents));
                return { loader: "js", contents };
              });
              policy.onLoad({ filter: /.*/, namespace: "project" }, ({ path }) => {
                demand(/\.[jt]s$/.test(path), "UNSUPPORTED_SOURCE");
                return { loader: path.endsWith(".ts") ? "ts" : "js", contents: read(path) };
              });
            },
          },
        ],
      });
      demand(output.outputFiles.length === 1 && !output.warnings.length, "INVALID_BUILD");
      bytes = Buffer.from(output.outputFiles[0].contents);
    }
    layers[id] = { ...meta, kind, body: bytes.toString("base64url"), sha256: digest(bytes) };
  }
  const pkg = sorted({
    ...manifest,
    format: "daydream.dream/1",
    protocolVersion: 5,
    sdk: 5,
    manifestVersion: 1,
    sdkVersion: version,
    layers,
  });
  return {
    pkg,
    report: {
      ...(rustInput ? {} : describe(pkg)),
      sdkVersion: version,
      compiler: compiler.version,
      ...(helpers.size ? { guestSdk: Object.fromEntries([...helpers].sort()) } : {}),
      sources: Object.fromEntries([...sources].map(([k, b]) => [k, digest(b)])),
    },
  };
}
export const defaults = {
  platforms: ["windows", "android", "web"],
  devices: ["desktop", "phone", "tablet"],
  windows: ["fullscreen", "split", "window"],
  inputAny: ["touch", "pointer", "pen"],
  orientation: ["portrait", "landscape"],
  minWidth: 240,
  minHeight: 240,
  preferredWidth: 720,
  preferredHeight: 600,
  memoryMiB: 8,
  required: [],
  optional: [],
};
export function init(dir) {
  demand(!existsSync(dir), "DIRECTORY_EXISTS");
  mkdirSync(dir);
  mkdirSync(join(dir, "frontend"));
  const manifest = {
    version: "0.1.0",
    defaultFrontend: "main",
    entries: {
      main: {
        entry: "frontend/main.ts",
        role: "frontend",
        version: "0.1.0",
        interface: 1,
        requires: {},
      },
    },
    actions: [],
    resources: [],
    requirements: defaults,
  };
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, {
    flag: "wx",
  });
  writeFileSync(
    join(dir, "frontend/main.ts"),
    'export function view(state: { page?: string }) {\n  return { title: "我的梦境", text: state.page ?? "欢迎来到这里", actions: [{id:"next", label:"下一页"}] };\n}\nexport function interact(id:string) { return id==="next" ? {state:{ page:"第二页" }} : {}; }\n',
    { flag: "wx" },
  );
}
function write(root, name, data) {
  const tmp = join(root, `${randomUUID()}.new`);
  writeFileSync(tmp, JSON.stringify(data), { flag: "wx" });
  renameSync(tmp, join(root, name));
}
export function verifyProject(root) {
  const pkg = JSON.parse(readFileSync(join(root, "dream.json"), "utf8"));
  const report = describe(pkg);
  const lock = JSON.parse(readProject(root, "dream.lock.json").toString("utf8"));
  demand(
    lock.packageManifestDigest === report.packageManifestDigest &&
      lock.sdkVersion === pkg.sdkVersion &&
      lock.compiler === "0.25.12" &&
      JSON.stringify(sorted(lock.layers)) === JSON.stringify(sorted(report.layers)),
    "PACKAGE_DIGEST_MISMATCH",
  );
  return report;
}
async function main() {
  const [mode, path] = process.argv.slice(2);
  const root = resolve(path ?? ".");
  if (mode === "init") return init(root);
  if (mode === "source") {
    const { sourceProject } = await import("./source.mjs");
    console.log(JSON.stringify(await sourceProject(root, await import("esbuild"), compileProject)));
    return;
  }
  if (mode === "bind") {
    const { emit } = await import("./bindings.mjs");
    const target = process.argv[4];
    demand(target, "Usage: daydream bind DIRECTORY NEW_OUTPUT_DIRECTORY");
    emit(
      JSON.parse(readProject(realpathSync(root), "manifest.json").toString("utf8")),
      resolve(target),
    );
    return;
  }
  if (mode === "verify") {
    console.log(JSON.stringify(verifyProject(root)));
    return;
  }
  demand(
    mode === "build" || mode === "check",
    "Usage: daydream init|check|build|verify|bind|source DIRECTORY",
  );
  const { pkg, report } = await compileProject(root, await import("esbuild"));
  if (mode === "build") {
    write(root, "dream.json", pkg);
    write(root, "dream.lock.json", report);
  }
  console.log(JSON.stringify(report));
}
if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
) {
  main().catch((e) => {
    console.error(e.errors?.[0]?.text ?? e.message);
    process.exitCode = 1;
  });
}
