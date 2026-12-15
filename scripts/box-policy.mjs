import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, join, relative, resolve, sep } from "node:path";
import { parse } from "yaml";
export const RELEASE_WORKFLOW_SHA256 =
  "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
export const boxName = (s) =>
  typeof s === "string" &&
  s.length <= 64 &&
  /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(s) &&
  s !== "shell" &&
  !s.startsWith("sbx-");
const PKG_NAME_RE = /^(?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*$/;
const PKG_ID_RE = /^((?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*)@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/;
const SNAP_KEY_RE = /^[A-Za-z0-9@._/+()-]+$/;
function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
export function inspectPackage(pkg, lock) {
  assert(
    pkg.private === true &&
      Object.hasOwn(pkg, "license") &&
      pkg.license === "MIT" &&
      Object.keys(pkg).every((k) =>
        ["name", "private", "type", "version", "dependencies", "description", "license"].includes(
          k,
        ),
      ),
    "package.json 字段不合规：必须 private=true、license=MIT 且不包含额外字段",
  );
  const deps = pkg.dependencies ?? {};
  assert(
    !Array.isArray(deps) && typeof deps === "object" && deps !== null,
    "package.json 的 dependencies 字段必须为对象",
  );
  for (const [name, version] of Object.entries(deps)) {
    assert(
      /^(?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*$/.test(name) &&
        !/^(@daydream\/|react$|react-dom$|@fluentui\/)/.test(name),
      `package.json 的 dependencies 字段 ${name} 不允许使用该依赖名`,
    );
    assert(
      typeof version === "string" && /^[~^]?\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(version) && lock,
      `package.json 的 dependencies.${name} 版本 ${String(version)} 不合规或缺少 pnpm-lock.yaml`,
    );
  }
  const directDeps = Object.keys(deps);
  assert(directDeps.length <= 32);
  if (lock !== undefined) {
    const data = parse(lock, { maxAliasCount: 0 });
    assert(String(data.lockfileVersion) === "9.0" && !data.patchedDependencies && !data.overrides);
    const packages = data.packages ?? {};
    assert(plainObject(packages));
    assert(Object.keys(packages).length <= 64);
    for (const [id, entry] of Object.entries(packages)) {
      assert(PKG_ID_RE.test(id));
      assert(plainObject(entry) && plainObject(entry.resolution));
      assert.deepEqual(Object.keys(entry.resolution), ["integrity"]);
      assert(/^sha(?:256|384|512)-[\w+/=]+$/.test(entry.resolution.integrity));
    }
    for (const name of directDeps)
      assert(Object.keys(packages).some((k) => k.startsWith(`${name}@`)));
    assert(/^lockfileVersion: (?:'9\.0'|"9\.0"|9\.0)\s*$/m.test(lock));
    if (directDeps.length)
      assert(/^\s+resolution: \{integrity: sha(?:256|384|512)-[\w+/=]+\}\s*$/m.test(lock));
    assert(
      !/(?:[\\%]|\b(?:file|link|git|https?|workspace|portal|github|ssh|patch|tarball|directory|repo|path|hooks|overrides|patchedDependencies)['"]?\s*[:+]|(?:^|[\s'"])\/|\.\.\/|!!|[&*]\w)/im.test(
        lock,
      ),
      "pnpm-lock.yaml 包含禁止的来源、路径或安装配置字段",
    );
    for (const line of lock.split("\n"))
      if (/\bresolution[\x27"]?\s*:/i.test(line))
        assert(
          /^\s+resolution: \{integrity: sha(?:256|384|512)-[\w+/=]+\}\s*$/.test(line),
          `pnpm-lock.yaml 的 resolution 行不合规: ${line.trim()}`,
        );
  }
  return directDeps;
}
export function parseLockedGraph(pkg, lock) {
  const directDeps = inspectPackage(pkg, lock);
  const deps = pkg.dependencies ?? {};
  const data = lock === undefined ? undefined : parse(lock, { maxAliasCount: 0 });
  const packages = data?.packages ?? {};
  const snapshots = data?.snapshots ?? {};
  assert(plainObject(packages) && plainObject(snapshots));
  assert(Object.keys(packages).length <= 64 && Object.keys(snapshots).length <= 64);
  for (const id of Object.keys(packages)) assert(PKG_ID_RE.test(id));
  const rootEdges = {};
  if (directDeps.length === 0) {
    if (lock !== undefined)
      assert(Object.keys(packages).length === 0 && Object.keys(snapshots).length === 0);
    return { directDeps: [], packages: {}, snapshots: {}, rootEdges: {} };
  }
  const importerDeps = data.importers?.["."]?.dependencies;
  assert(plainObject(importerDeps));
  assert.deepEqual(Object.keys(importerDeps).sort(), [...directDeps].sort());
  function basePkgId(snapKey) {
    assert(
      typeof snapKey === "string" &&
        SNAP_KEY_RE.test(snapKey) &&
        !snapKey.includes("..") &&
        !/\s/.test(snapKey),
    );
    let depth = 0;
    for (const char of snapKey) {
      if (char === "(") depth++;
      else if (char === ")") {
        assert(depth > 0);
        depth--;
      }
    }
    assert.equal(depth, 0);
    const base = snapKey.includes("(") ? snapKey.slice(0, snapKey.indexOf("(")) : snapKey;
    assert(PKG_ID_RE.test(base) && Object.hasOwn(packages, base));
    return base;
  }
  for (const name of [...directDeps].sort()) {
    const importerDep = importerDeps[name];
    assert(plainObject(importerDep));
    assert(importerDep.specifier === deps[name]);
    assert(
      typeof importerDep.version === "string" &&
        importerDep.version.length > 0 &&
        !importerDep.version.includes("/") &&
        !importerDep.version.startsWith("link:") &&
        !importerDep.version.startsWith("file:"),
    );
    const rootSnapKey = `${name}@${importerDep.version}`;
    assert(Object.hasOwn(snapshots, rootSnapKey));
    rootEdges[name] = rootSnapKey;
  }
  const reachableSnapshots = new Set();
  const reachablePackages = new Set();
  const queue = [...new Set(Object.values(rootEdges))];
  const queued = new Set(queue);
  for (let index = 0; index < queue.length; index++) {
    const snapKey = queue[index];
    const base = basePkgId(snapKey);
    reachableSnapshots.add(snapKey);
    reachablePackages.add(base);
    const snapshot = snapshots[snapKey];
    assert(plainObject(snapshot));
    for (const field of ["dependencies", "optionalDependencies"]) {
      const optional = field === "optionalDependencies";
      const entries = snapshot[field] ?? {};
      assert(plainObject(entries));
      for (const [depName, depVer] of Object.entries(entries)) {
        assert(PKG_NAME_RE.test(depName));
        assert(
          typeof depVer === "string" &&
            depVer.length > 0 &&
            !depVer.includes("/") &&
            !/\s/.test(depVer) &&
            !/^[a-z][a-z0-9+.-]*:/i.test(depVer),
        );
        const childSnapKey = `${depName}@${depVer}`;
        if (!Object.hasOwn(snapshots, childSnapKey)) {
          assert(optional);
          continue;
        }
        if (!queued.has(childSnapKey)) {
          queued.add(childSnapKey);
          queue.push(childSnapKey);
        }
      }
    }
  }
  assert(reachableSnapshots.size === Object.keys(snapshots).length);
  assert(reachablePackages.size === Object.keys(packages).length);
  return { directDeps, packages, snapshots, rootEdges };
}
function directory(dir) {
  const st = lstatSync(dir);
  assert(
    st.isDirectory() && !st.isSymbolicLink() && realpathSync(dir) === dir,
    `${dir} 必须为实体目录且不允许符号链接或越界路径`,
  );
}
function ordinary(file, root) {
  const st = lstatSync(file);
  assert(
    st.isFile() && !st.isSymbolicLink() && st.nlink === 1,
    `${file} 必须为常规文件且不允许符号链接或硬链接`,
  );
  assert(
    realpathSync(file) === file && file.startsWith(root + sep),
    `${file} 的真实路径必须位于 ${root} 目录内`,
  );
}
function license(bytes, file) {
  // Pin the complete starter grant, including its copyright and disclaimer.
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  assert.equal(
    createHash("sha256").update(text.replaceAll("\r\n", "\n")).digest("hex"),
    "613830ba7d7724e761c445f06458c9a747d27008499f8d5d500c283985ed792f",
    `${file} 的 LICENSE 内容必须与模板 MIT 许可原文完全一致`,
  );
}
function validateStarterManifest(manifest) {
  assert(plainObject(manifest));
  const {
    slug,
    version,
    name,
    roomCode,
    author,
    category,
    description,
    summary,
    icon,
    displayMode,
    accentPreset,
    platforms,
    formFactors,
    capabilities,
    wasiVersion,
  } = manifest;
  assert(
    Object.keys(manifest).every((key) =>
      [
        "slug",
        "version",
        "name",
        "roomCode",
        "author",
        "category",
        "description",
        "summary",
        "icon",
        "displayMode",
        "accentPreset",
        "platforms",
        "formFactors",
        "capabilities",
        "sdk",
        "permissions",
        "wasiVersion",
      ].includes(key),
    ),
  );
  assert(
    typeof slug === "string" &&
      /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug) &&
      slug !== "shell" &&
      !slug.startsWith("sbx-"),
  );
  assert(typeof version === "string" && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version));
  const emoji =
    /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20E3|\uFE0F/u;
  for (const [text, limit] of [
    [name, 64],
    [author, 64],
    [category, 32],
    [description, 300],
    [summary, 80],
  ]) {
    assert(
      typeof text === "string" &&
        text.trim().length > 0 &&
        [...text].length <= limit &&
        !emoji.test(text),
    );
  }
  assert(Buffer.byteLength(JSON.stringify(summary)) <= 240);
  assert(
    typeof roomCode === "string" &&
      [...roomCode].length <= 16 &&
      /^[A-Z0-9]+(?:-[A-Z0-9]+)*$/.test(roomCode),
  );
  assert(
    [
      "Receipt",
      "Utensils",
      "Lightbulb",
      "Canvas",
      "Film",
      "Activity",
      "Archive",
      "Book",
      "Box",
      "Calendar",
      "Camera",
      "Cloud",
      "Compass",
      "File",
      "Folder",
      "Gift",
      "Globe",
      "Heart",
      "Home",
      "Map",
      "Music",
      "Palette",
      "Star",
      "Sun",
      "Timer",
    ].includes(icon),
  );
  assert(["standard", "immersive"].includes(displayMode));
  assert(["amber", "emerald", "indigo", "rose", "cyan", "slate"].includes(accentPreset));
  assert(
    Array.isArray(platforms) &&
      platforms.length > 0 &&
      new Set(platforms).size === platforms.length &&
      platforms.every((p) => ["web", "pwa", "windows", "android", "ios-pwa"].includes(p)),
  );
  assert(
    Array.isArray(formFactors) &&
      formFactors.length > 0 &&
      new Set(formFactors).size === formFactors.length &&
      formFactors.every((f) => ["desktop", "mobile", "tablet"].includes(f)),
  );
  assert(
    plainObject(capabilities) &&
      Object.keys(capabilities).length === 2 &&
      Array.isArray(capabilities.required) &&
      Array.isArray(capabilities.optional),
  );
  assert(capabilities.required.length <= 32 && capabilities.optional.length <= 32);
  const permissions = [...capabilities.required, ...capabilities.optional];
  assert(
    permissions.every(
      (p) => typeof p === "string" && p.length <= 128 && /^[A-Za-z0-9][A-Za-z0-9_.:-]*$/.test(p),
    ) && new Set(permissions).size === permissions.length,
  );
  assert(["none", "0.2", "preview1"].includes(wasiVersion));
  assert(
    wasiVersion !== "none" ||
      (!permissions.includes("wasi.compute") && manifest.wasi === undefined),
  );
}
export function starter() {
  const root = resolve("templates/miniapp-starter");
  directory(root);
  const names = [
    ".forgejo/workflows/release.yml",
    ".gitignore",
    "LICENSE",
    "index.tsx",
    "manifest.json",
    "package.json",
    "tsconfig.json",
  ];
  const files = new Map();
  const dirs = [];
  function visit(base, rel) {
    for (const name of readdirSync(base).sort()) {
      const file = join(base, name);
      const st = lstatSync(file);
      const relPath = rel ? `${rel}/${name}` : name;
      assert(!st.isSymbolicLink() && realpathSync(file) === file);
      if (st.isDirectory()) {
        dirs.push(relPath);
        visit(file, relPath);
        continue;
      }
      ordinary(file, root);
      files.set(relPath, readFileSync(file));
    }
  }
  visit(root, "");
  assert.deepEqual([...files.keys()], names);
  assert.deepEqual(dirs.sort(), [".forgejo", ".forgejo/workflows"]);
  assert.equal(sha256(files.get(".forgejo/workflows/release.yml")), RELEASE_WORKFLOW_SHA256);
  assert.equal(
    new TextDecoder("utf-8", { fatal: true }).decode(files.get(".gitignore")),
    "node_modules/\ndist/\n.cache/\n*.dddata\n*.sqlite\n*.jsonl\n*.csv\n",
  );
  license(files.get("LICENSE"));
  const decode = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  inspectPackage(JSON.parse(decode(files.get("package.json"))));
  assert.deepEqual(JSON.parse(decode(files.get("tsconfig.json"))), compilerConfig);
  validateStarterManifest(JSON.parse(decode(files.get("manifest.json"))));
  return files;
}
// Engineering metadata is never a business module, including via a re-export.
export function sourceFile(file) {
  return (
    /\.(?:[jt]sx?|[mc]js|json|css)$/.test(file) &&
    !/^(?:package|tsconfig[^/]*)\.json$/i.test(basename(file))
  );
}
function releaseWorkflow(directory, root) {
  const st = lstatSync(directory);
  assert(st.isDirectory() && !st.isSymbolicLink() && realpathSync(directory) === directory);
  assert.deepEqual(readdirSync(directory).sort(), ["workflows"]);
  const workflows = join(directory, "workflows");
  const workflowsStat = lstatSync(workflows);
  assert(
    workflowsStat.isDirectory() &&
      !workflowsStat.isSymbolicLink() &&
      realpathSync(workflows) === workflows,
  );
  assert.deepEqual(readdirSync(workflows).sort(), ["release.yml"]);
  const release = join(workflows, "release.yml");
  ordinary(release, root);
  assert.equal(sha256(readFileSync(release)), RELEASE_WORKFLOW_SHA256);
}
export function safeBox(slug) {
  assert(boxName(slug), `小程序 slug 不合法: ${String(slug)}`);
  const dir = resolve("miniapps", slug);
  directory(dir);
  const sources = [];
  const wasmFiles = [];
  let wasmBytes = 0;
  function visit(base) {
    for (const name of readdirSync(base)) {
      const file = join(base, name);
      const st = lstatSync(file);
      if (name === "node_modules" && base === dir) {
        assert(
          st.isDirectory() && !st.isSymbolicLink(),
          `${file} 必须为盒内的实体 node_modules 目录`,
        );
        continue;
      }
      if (name === ".cache") {
        assert(
          st.isDirectory() &&
            !st.isSymbolicLink() &&
            realpathSync(file) === file &&
            file.startsWith(dir + sep),
          `${file} 只能为盒内的实体 .cache 目录`,
        );
        continue;
      }
      if (base === dir && name.startsWith(".")) {
        if (name === ".gitignore") {
          ordinary(file, dir);
          continue;
        }
        if (name === ".forgejo") {
          releaseWorkflow(file, dir);
          continue;
        }
        if (name === ".cache") {
          assert(st.isDirectory() && !st.isSymbolicLink() && realpathSync(file) === file);
          continue;
        }
        assert.fail("Unexpected dot entry");
      }
      assert(
        !st.isSymbolicLink() && !name.startsWith(".") && realpathSync(file).startsWith(dir + sep),
        `${file} 不允许符号链接、隐藏文件或越界路径`,
      );
      if (st.isDirectory()) {
        assert(name !== "LICENSE", `${file} 目录不能被命名为 LICENSE`);
        assert(!/^(?:server|api|backend)$/i.test(name), `${file} 目录名被禁止`);
        visit(file);
        continue;
      }
      ordinary(file, dir);
      if (name === "LICENSE" && base === dir) continue;
      const rel = relative(dir, file).split(sep).join("/");
      if (name.endsWith(".wasm")) {
        assert(wasmFiles.length < 8, `miniapps/${slug} 最多允许 8 个 .wasm 文件: ${file}`);
        assert(
          rel.length <= 256 &&
            /^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/.test(rel),
          `WASM 文件路径不合规: miniapps/${slug}/${rel}`,
        );
        wasmBytes += st.size;
        assert(
          wasmBytes <= 4194304,
          `miniapps/${slug} 的 .wasm 文件总大小不能超过 4 MiB (4194304 字节): ${file}`,
        );
        wasmFiles.push(file);
        continue;
      }
      if (sourceFile(file)) sources.push(file);
      else
        assert(
          /\.(?:json|md)$/.test(name) || name === "pnpm-lock.yaml",
          `miniapps/${slug}/${rel} 为不支持的文件类型`,
        );
    }
  }
  visit(dir);
  for (const name of ["LICENSE", "index.tsx", "manifest.json", "package.json", "tsconfig.json"])
    ordinary(join(dir, name), dir);
  license(readFileSync(join(dir, "LICENSE")), join(dir, "LICENSE"));
  const lock = join(dir, "pnpm-lock.yaml");
  const deps = inspectPackage(
    JSON.parse(readFileSync(join(dir, "package.json"), "utf8")),
    existsSync(lock) ? readFileSync(lock, "utf8") : undefined,
  );
  wasmFiles.sort((a, b) =>
    relative(dir, a) < relative(dir, b) ? -1 : relative(dir, a) > relative(dir, b) ? 1 : 0,
  );
  return { dir, deps, sources, wasmFiles };
}
export const compilerConfig = {
  extends: "../../tsconfig.base.json",
  compilerOptions: {
    jsx: "react-jsx",
    noEmit: true,
    types: [],
    paths: {
      react: ["../../packages/ui/node_modules/@types/react"],
      "react/*": ["../../packages/ui/node_modules/@types/react/*"],
      "react-dom": ["../../packages/ui/node_modules/@types/react-dom"],
      "@fluentui/react-icons": ["../../packages/ui/node_modules/@fluentui/react-icons"],
      "@daydream/contracts": ["../../packages/contracts/dist/index.d.ts"],
      "@daydream/sdk": ["../../packages/sdk/dist/index.d.ts"],
      "@daydream/sdk/react": ["../../packages/sdk/dist/react.d.ts"],
      "@daydream/sdk/testing": ["../../packages/sdk/dist/testing.d.ts"],
      "@daydream/ui": ["../../packages/ui/dist/index.d.ts"],
    },
  },
  include: ["**/*.tsx", "**/*.ts"],
};
