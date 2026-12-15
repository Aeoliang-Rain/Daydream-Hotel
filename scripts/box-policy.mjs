import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { basename, join, relative, resolve, sep } from "node:path";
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
  if (lock !== undefined) {
    const data = parse(lock, { maxAliasCount: 0 });
    assert(
      String(data.lockfileVersion) === "9.0" && !data.patchedDependencies && !data.overrides,
      "pnpm-lock.yaml 的 lockfileVersion 必须为 9.0 且禁止 patchedDependencies 与 overrides 字段",
    );
    for (const [key, entry] of Object.entries(data.packages ?? {})) {
      assert.deepEqual(
        Object.keys(entry.resolution ?? {}),
        ["integrity"],
        `pnpm-lock.yaml 的 packages.${key}.resolution 字段不合规`,
      );
      assert(
        /^sha(?:256|384|512)-[\w+/=]+$/.test(entry.resolution.integrity),
        `pnpm-lock.yaml 的 packages.${key}.resolution.integrity 校验和格式无效`,
      );
    }
    for (const name of Object.keys(deps))
      assert(
        Object.keys(data.packages ?? {}).some((k) => k.startsWith(`${name}@`)),
        `pnpm-lock.yaml 缺少依赖 ${name} 的锁定条目`,
      );
    assert(
      /^lockfileVersion: (?:'9\.0'|"9\.0"|9\.0)\s*$/m.test(lock),
      "pnpm-lock.yaml 必须声明 lockfileVersion: '9.0'",
    );
    if (Object.keys(deps).length)
      assert(
        /^\s+resolution: \{integrity: sha(?:256|384|512)-[\w+/=]+\}\s*$/m.test(lock),
        "pnpm-lock.yaml 缺少合法的 resolution.integrity 字段",
      );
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
  return Object.keys(deps);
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
export function starter() {
  const root = resolve("templates/miniapp-starter");
  directory(root);
  const names = ["LICENSE", "index.tsx", "manifest.json", "package.json", "tsconfig.json"];
  assert.deepEqual(
    readdirSync(root).sort(),
    names,
    `${root} 目录必须且只能包含文件: ${names.join(", ")}`,
  );
  for (const name of names) ordinary(join(root, name), root);
  const files = new Map(names.map((name) => [name, readFileSync(join(root, name))]));
  license(files.get("LICENSE"), join(root, "LICENSE"));
  inspectPackage(JSON.parse(files.get("package.json")));
  assert.deepEqual(
    JSON.parse(files.get("tsconfig.json")),
    compilerConfig,
    `${join(root, "tsconfig.json")} 必须与 box-policy.mjs 的 compilerConfig 完全一致`,
  );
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
