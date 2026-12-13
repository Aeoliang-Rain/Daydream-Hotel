import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, join, resolve, sep } from "node:path";
import { parse } from "yaml";
export const boxName = (s) =>
  typeof s === "string" &&
  s.length <= 64 &&
  /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(s) &&
  s !== "shell" &&
  !s.startsWith("sbx-");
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
  );
  const deps = pkg.dependencies ?? {};
  assert(!Array.isArray(deps) && typeof deps === "object");
  for (const [name, version] of Object.entries(deps)) {
    assert(
      /^(?:@[a-z0-9-]+\/)?[a-z0-9][a-z0-9._-]*$/.test(name) &&
        !/^(@daydream\/|react$|react-dom$|@fluentui\/)/.test(name),
    );
    assert(
      typeof version === "string" && /^[~^]?\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(version) && lock,
    );
  }
  if (lock !== undefined) {
    const data = parse(lock, { maxAliasCount: 0 });
    assert(String(data.lockfileVersion) === "9.0" && !data.patchedDependencies && !data.overrides);
    for (const entry of Object.values(data.packages ?? {})) {
      assert.deepEqual(Object.keys(entry.resolution), ["integrity"]);
      assert(/^sha(?:256|384|512)-[\w+/=]+$/.test(entry.resolution.integrity));
    }
    for (const name of Object.keys(deps))
      assert(Object.keys(data.packages ?? {}).some((k) => k.startsWith(`${name}@`)));
    assert(/^lockfileVersion: (?:'9\.0'|"9\.0"|9\.0)\s*$/m.test(lock));
    if (Object.keys(deps).length)
      assert(/^\s+resolution: \{integrity: sha(?:256|384|512)-[\w+/=]+\}\s*$/m.test(lock));
    assert(
      !/(?:[\\%]|\b(?:file|link|git|https?|workspace|portal|github|ssh|patch|tarball|directory|repo|path|hooks|overrides|patchedDependencies)['"]?\s*[:+]|(?:^|[\s'"])\/|\.\.\/|!!|[&*]\w)/im.test(
        lock,
      ),
    );
    for (const line of lock.split("\n"))
      if (/\bresolution[\x27"]?\s*:/i.test(line))
        assert(/^\s+resolution: \{integrity: sha(?:256|384|512)-[\w+/=]+\}\s*$/.test(line));
  }
  return Object.keys(deps);
}
function directory(dir) {
  const st = lstatSync(dir);
  assert(st.isDirectory() && !st.isSymbolicLink() && realpathSync(dir) === dir);
}
function ordinary(file, root) {
  const st = lstatSync(file);
  assert(st.isFile() && !st.isSymbolicLink() && st.nlink === 1);
  assert(realpathSync(file) === file && file.startsWith(root + sep));
}
function license(bytes) {
  // Pin the complete starter grant, including its copyright and disclaimer.
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  assert.equal(
    createHash("sha256").update(text.replaceAll("\r\n", "\n")).digest("hex"),
    "613830ba7d7724e761c445f06458c9a747d27008499f8d5d500c283985ed792f",
  );
}
export function starter() {
  const root = resolve("templates/miniapp-starter");
  directory(root);
  const names = ["LICENSE", "index.tsx", "manifest.json", "package.json", "tsconfig.json"];
  assert.deepEqual(readdirSync(root).sort(), names);
  for (const name of names) ordinary(join(root, name), root);
  const files = new Map(names.map((name) => [name, readFileSync(join(root, name))]));
  license(files.get("LICENSE"));
  inspectPackage(JSON.parse(files.get("package.json")));
  assert.deepEqual(JSON.parse(files.get("tsconfig.json")), compilerConfig);
  JSON.parse(files.get("manifest.json"));
  return files;
}
// Engineering metadata is never a business module, including via a re-export.
export function sourceFile(file) {
  return (
    /\.(?:[jt]sx?|[mc]js|json|css)$/.test(file) &&
    !/^(?:package|tsconfig[^/]*)\.json$/i.test(basename(file))
  );
}
export function safeBox(slug) {
  assert(boxName(slug));
  const dir = resolve("miniapps", slug);
  directory(dir);
  const sources = [];
  function visit(base) {
    for (const name of readdirSync(base)) {
      const file = join(base, name);
      const st = lstatSync(file);
      if (name === "node_modules" && base === dir) {
        assert(st.isDirectory() && !st.isSymbolicLink());
        continue;
      }
      assert(
        !st.isSymbolicLink() && !name.startsWith(".") && realpathSync(file).startsWith(dir + sep),
      );
      if (st.isDirectory()) {
        assert(name !== "LICENSE");
        assert(!/^(?:server|api|backend)$/i.test(name));
        visit(file);
        continue;
      }
      ordinary(file, dir);
      if (name === "LICENSE" && base === dir) continue;
      if (sourceFile(file)) sources.push(file);
      else assert(/\.(?:json|md)$/.test(name) || name === "pnpm-lock.yaml");
    }
  }
  visit(dir);
  for (const name of ["LICENSE", "index.tsx", "manifest.json", "package.json", "tsconfig.json"])
    ordinary(join(dir, name), dir);
  license(readFileSync(join(dir, "LICENSE")));
  const lock = join(dir, "pnpm-lock.yaml");
  const deps = inspectPackage(
    JSON.parse(readFileSync(join(dir, "package.json"), "utf8")),
    existsSync(lock) ? readFileSync(lock, "utf8") : undefined,
  );
  return { dir, deps, sources };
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
      ...Object.fromEntries(
        ["contracts", "sdk", "ui"].map((p) => [
          `@daydream/${p}`,
          [`../../packages/${p}/dist/index.d.ts`],
        ]),
      ),
    },
  },
  include: ["**/*.tsx", "**/*.ts"],
};
