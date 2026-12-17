import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, posix } from "node:path";
import { parse } from "yaml";

const lock = (file) => parse(readFileSync(file, "utf8"), { maxAliasCount: 0 });
const pinned = lock("pnpm-lock.yaml");
const lines = readFileSync("THIRD-PARTY-NOTICES.txt", "utf8").split("\n");
const start = lines.indexOf("Package and version   SPDX expression   Scope") + 1;
const end = lines.indexOf("End of package inventory");
assert(start > 0 && end > start);
const notices = new Map();
for (const line of lines.slice(start, end)) {
  if (!line) continue;
  const [name, spdx, scope, ...extra] = line.split("   ");
  assert(!notices.has(name) && spdx && !extra.length);
  assert(/^(?:build|web|api(?:-optional)?(?:\+web)?)$/.test(scope));
  notices.set(name, { spdx, scope });
}
assert.deepEqual([...notices.keys()], Object.keys(pinned.packages).sort());

export function checkNotices(root, production) {
  const store = join(root, "node_modules/.pnpm");
  const installed = lock(join(store, "lock.yaml"));
  const names = Object.keys(installed.packages);
  for (const id of names) {
    assert.deepEqual(installed.packages[id].resolution, pinned.packages[id].resolution);
    assert(notices.has(id), id);
    if (production) assert(notices.get(id).scope.startsWith("api"), id);
  }
  const snapshots = Object.keys(installed.snapshots);
  for (const key of snapshots) assert(notices.has(key.split("(")[0]), key);
  const actual = new Set();
  for (const item of readdirSync(store, { withFileTypes: true })) {
    if (!item.isDirectory() || item.name === "node_modules") continue;
    const dir = join(store, item.name, "node_modules");
    function visit(parent, scope = "") {
      for (const entry of readdirSync(parent, { withFileTypes: true })) {
        if (!entry.isDirectory() || entry.name === ".bin") continue;
        const path = join(parent, entry.name);
        if (!scope && entry.name.startsWith("@")) {
          visit(path, `${entry.name}/`);
          continue;
        }
        const pkg = JSON.parse(readFileSync(join(path, "package.json")));
        const id = `${pkg.name}@${pkg.version}`;
        assert.equal(scope + entry.name, pkg.name);
        assert(Object.hasOwn(installed.packages, id), id);
        let license = pkg.license;
        // These two releases ship the LLVM exception in LICENSE but omit the manifest field.
        if (
          license === undefined &&
          [
            "@bytecodealliance/componentize-js@0.19.3",
            "@bytecodealliance/componentize-js@0.23.0",
          ].includes(id)
        ) {
          assert.equal(
            createHash("sha256")
              .update(readFileSync(join(path, "LICENSE")))
              .digest("hex"),
            "268872b9816f90fd8e85db5a28d33f8150ebb8dd016653fb39ef1f94f2686bc5",
          );
          license = "Apache-2.0 WITH LLVM-exception";
        }
        assert.equal(notices.get(id)?.spdx, license, id);
        if (production) assert(notices.get(id).scope.split("+").includes("api"), id);
        actual.add(id);
      }
    }
    visit(dir);
  }
  assert(actual.size > 0);
  if (production) {
    assert.deepEqual(
      new Set([...notices].filter(([, v]) => v.scope.split("+").includes("api")).map(([k]) => k)),
      actual,
    );
  }
  console.log(
    production ? "Production" : "Workspace",
    "notices",
    notices.size,
    "lock",
    names.length,
    "snapshots",
    snapshots.length,
    "installed",
    actual.size,
    "missing=0",
  );
}

// Reconstruct from the reviewed lock in an empty workspace. Never use dependency
// files from the build tree or a manifest supplied alongside the image as trust input.
export function expectedFiles() {
  assert(
    process.platform === "linux" &&
      process.arch === "x64" &&
      process.report.getReport().header.glibcVersionRuntime,
    "Release requires Linux x64 with glibc",
  );
  const tmp = mkdtempSync(join(tmpdir(), "production-"));
  try {
    const packages = ["apps/api/package.json", "packages/contracts/package.json"];
    for (const path of [...packages, "package.json", "pnpm-workspace.yaml", "pnpm-lock.yaml"])
      cpSync(path, join(tmp, path));
    const manager = process.env.npm_execpath ?? "pnpm";
    const js = /\.[cm]?js$/.test(manager);
    const run = (...args) =>
      execFileSync(js ? process.execPath : manager, js ? [manager, ...args] : args, {
        cwd: tmp,
        encoding: "utf8",
      });
    assert.equal(
      `pnpm@${run("--version").trim()}`,
      JSON.parse(readFileSync("package.json")).packageManager,
    );
    run(
      "install",
      "--offline",
      "--prod",
      "--frozen-lockfile",
      "--ignore-scripts",
      "--config.package-import-method=copy",
    );
    checkNotices(tmp, true);
    for (const path of [".modules.yaml", ".pnpm-workspace-state-v1.json"])
      rmSync(join(tmp, "node_modules", path), { force: true });
    const files = new Map();
    for (const path of [
      "app",
      "app/apps",
      "app/apps/api",
      "app/packages",
      "app/packages/contracts",
      "app/plugins-builtin",
      "data",
      "data/uploads",
    ])
      files.set(path, { type: "dir" });
    const add = (root, rel) => {
      const path = join(root, rel);
      const name = `app/${rel}`;
      assert(!files.has(name));
      const st = lstatSync(path);
      if (st.isDirectory()) {
        files.set(name, { type: "dir" });
        for (const child of readdirSync(path).sort()) add(root, `${rel}/${child}`);
      } else if (st.isSymbolicLink()) {
        assert(root === tmp);
        const target = readlinkSync(path);
        assert(!posix.isAbsolute(target));
        files.set(name, { type: "symlink", target });
      } else {
        assert(st.isFile());
        files.set(name, {
          type: "file",
          sha256: createHash("sha256").update(readFileSync(path)).digest("hex"),
        });
      }
    };
    for (const root of ["node_modules", "apps/api/node_modules", "packages/contracts/node_modules"])
      add(tmp, root);
    for (const file of [
      ...packages,
      "packages/contracts/LICENSE",
      "packages/contracts/dist",
      "apps/api/dist",
    ])
      add(".", file);
    assert.equal(readdirSync("dist-plugins").length, 0);
    for (const [name, entry] of files)
      if (entry.type === "symlink") {
        const resolved = posix.join(posix.dirname(name), entry.target);
        assert(resolved.startsWith("app/") && files.has(resolved), name);
      }
    return new Map([...files].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

export function expectedBuilderFiles() {
  assert(
    process.platform === "linux" &&
      process.arch === "x64" &&
      process.report.getReport().header.glibcVersionRuntime,
    "Release requires Linux x64 with glibc",
  );
  const tmp = mkdtempSync(join(tmpdir(), "builder-"));
  try {
    const manifests = [
      "package.json",
      "pnpm-workspace.yaml",
      "pnpm-lock.yaml",
      "packages/contracts/package.json",
      "packages/sdk/package.json",
      "packages/ui/package.json",
      "apps/web/package.json",
    ];
    for (const path of manifests) cpSync(path, join(tmp, path));
    const manager = process.env.npm_execpath ?? "pnpm";
    const js = /\.[cm]?js$/.test(manager);
    const run = (...args) =>
      execFileSync(js ? process.execPath : manager, js ? [manager, ...args] : args, {
        cwd: tmp,
        encoding: "utf8",
      });
    assert.equal(
      `pnpm@${run("--version").trim()}`,
      JSON.parse(readFileSync("package.json")).packageManager,
    );
    run(
      "install",
      "--offline",
      "--frozen-lockfile",
      "--ignore-scripts",
      "--config.package-import-method=copy",
    );
    checkNotices(tmp, false);
    for (const path of [".modules.yaml", ".pnpm-workspace-state-v1.json"])
      rmSync(join(tmp, "node_modules", path), { force: true });
    const files = new Map();
    for (const path of [
      "opt",
      "opt/daydream-builder",
      "opt/daydream-builder/apps",
      "opt/daydream-builder/apps/web",
      "opt/daydream-builder/packages",
      "opt/daydream-builder/packages/contracts",
      "opt/daydream-builder/packages/sdk",
      "opt/daydream-builder/packages/ui",
      "opt/daydream-builder/packages/ui/src",
      "opt/daydream-builder/scripts",
      "opt/daydream-builder/deploy",
      "opt/daydream-builder/deploy/forgejo",
    ])
      files.set(path, { type: "dir" });
    const prefix = "opt/daydream-builder/";
    const add = (root, rel) => {
      const path = join(root, rel);
      const name = `${prefix}${rel}`;
      assert(!files.has(name));
      const st = lstatSync(path);
      if (st.isDirectory()) {
        files.set(name, { type: "dir" });
        for (const child of readdirSync(path).sort()) add(root, `${rel}/${child}`);
      } else if (st.isSymbolicLink()) {
        assert(root === tmp);
        const target = readlinkSync(path);
        assert(!posix.isAbsolute(target));
        files.set(name, { type: "symlink", target });
      } else {
        assert(st.isFile());
        files.set(name, {
          type: "file",
          sha256: createHash("sha256").update(readFileSync(path)).digest("hex"),
        });
      }
    };
    for (const root of [
      "node_modules",
      "apps/web/node_modules",
      "packages/contracts/node_modules",
      "packages/sdk/node_modules",
      "packages/ui/node_modules",
    ])
      if (existsSync(join(tmp, root))) add(tmp, root);
    for (const file of [
      "package.json",
      "apps/web/package.json",
      "packages/contracts/package.json",
      "packages/sdk/package.json",
      "packages/ui/package.json",
      "packages/contracts/dist",
      "packages/sdk/dist",
      "packages/ui/dist",
      "packages/ui/src/theme.css",
      "packages/ui/src/icons.tsx",
      "packages/ui/src/overlays.tsx",
      "packages/ui/src/primitives.tsx",
      "scripts/box-policy.mjs",
      "scripts/check-guards.mjs",
      "scripts/plugin-build.mjs",
      "deploy/forgejo/compile-miniapp.mjs",
      "deploy/forgejo/materialize-deps.mjs",
      "deploy/forgejo/wasi-compile.mjs",
      "deploy/forgejo/release.yml",
      "deploy/images.lock.json",
    ])
      add(".", file);
    for (const [name, entry] of files)
      if (entry.type === "symlink") {
        const resolved = posix.join(posix.dirname(name), entry.target);
        assert(resolved.startsWith(prefix) && files.has(resolved), name);
      }
    return new Map([...files].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}
