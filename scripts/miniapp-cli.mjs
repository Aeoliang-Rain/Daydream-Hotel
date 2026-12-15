import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  watch,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { boxName, compilerConfig, safeBox, starter } from "./box-policy.mjs";

const [action, slug, ...flags] = process.argv.slice(2);
const arg = (k) => (flags.includes(k) ? flags[flags.indexOf(k) + 1] : undefined);
const write = (file, obj) => writeFileSync(file, `${JSON.stringify(obj, null, 2)}\n`);
const text = (f) => readFileSync(f, "utf8");
const lock = () => createHash("sha256").update(readFileSync("pnpm-lock.yaml")).digest("hex");
const pnpm = (...args) => {
  const p = process.env.npm_execpath;
  const js = p && /\.[cm]?js$/.test(p);
  if (!p && process.platform === "win32")
    execFileSync("pnpm.cmd", args, { stdio: "inherit", shell: true });
  else
    execFileSync(js ? process.execPath : (p ?? "pnpm"), js ? [p, ...args] : args, {
      stdio: "inherit",
    });
};

const USAGE = `用法: node scripts/miniapp-cli.mjs <操作> <slug|--all> [参数]

操作:
  new <slug> [--room <房号>]                    从 templates/miniapp-starter 创建新房间
  install <slug|--all> [--frozen] [--offline]   安装房间私有依赖（--frozen 冻结锁文件）
  guard <slug|--all>                            运行源码守卫（禁止网络全局对象与动态导入）
  check <slug|--all>                            校验 tsconfig 并运行 TypeScript 类型检查
  build <slug|--all>                            构建并输出调试包，发布全量开发清单
  pack <slug|--all>                             构建并生成 dist-plugins-pack/<slug>/<slug>.ddapp.json
  publish <slug> [--dir <目录>] [--seed-from <目录>] [--expected-registry-sha256 <摘要>] [--delete]
                                                发布单个房间到插件目录
  dev <slug>                                    监听单盒变更并持续构建
  registry <slug|--all>                         校验全部清单后退出
  help, --help, -h                              显示本帮助

说明:
  仅支持上述操作；未知操作、缺少必需 slug 或非法 slug 会打印本帮助并以状态码 1 退出。
  --all 仅适用于 install、guard、check、build、pack、registry。
  --frozen 显式要求 install 使用冻结锁文件；--offline 使用离线缓存。
`;

const ACTIONS = new Set([
  "new",
  "install",
  "guard",
  "check",
  "build",
  "pack",
  "publish",
  "dev",
  "registry",
]);
const MULTI_ACTIONS = new Set(["install", "guard", "check", "build", "pack", "registry"]);
const context = { slug: null, file: null };

function setContext(slugName, file = null) {
  context.slug = slugName;
  context.file = file;
}

function printUsageError(message) {
  console.error(message);
  console.error(USAGE);
  process.exitCode = 1;
}

function formatError(error) {
  const owner = context.slug ? `小程序 ${context.slug}` : "小程序 CLI";
  const where = context.file ? ` (${context.file})` : "";
  if (error && Array.isArray(error.issues)) {
    const issues = error.issues
      .map((issue) => {
        const path =
          Array.isArray(issue.path) && issue.path.length > 0 ? issue.path.join(".") : "(root)";
        return `${path}: ${issue.message}`;
      })
      .join("; ");
    return `${owner}${where} 校验失败: ${issues}`;
  }
  const message =
    error instanceof Error
      ? error.code === "ENOENT" && error.path
        ? `缺少输入文件 ${error.path}: ${error.message}`
        : error.message
      : String(error);
  return `${owner}${where} 校验失败: ${message}`;
}

function inspectWasmAsset(inspectWasmFn, bytes, version, assetPath) {
  try {
    return inspectWasmFn(bytes, version);
  } catch (error) {
    throw new Error(
      `WASM 资源 ${assetPath} 校验失败: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

function parseCommand() {
  if (action === "help" || action === "--help" || action === "-h") {
    console.log(USAGE);
    return "help";
  }
  if (!action || !ACTIONS.has(action)) {
    printUsageError(action ? `未知操作: ${action}` : "缺少操作");
    return null;
  }
  if (slug === undefined || slug.length === 0) {
    printUsageError(
      `操作 ${action} 缺少必需的 slug${MULTI_ACTIONS.has(action) ? " 或 --all" : ""}`,
    );
    return null;
  }
  if (slug === "--all") {
    if (!MULTI_ACTIONS.has(action)) {
      printUsageError(`操作 ${action} 不支持 --all，请指定单个 slug`);
      return null;
    }
  } else if (!boxName(slug)) {
    printUsageError(`操作 ${action} 的 slug 不合法: ${slug}`);
    return null;
  }
  return "run";
}

async function main() {
  const all = slug === "--all";
  if (action === "new") {
    setContext(slug, join("miniapps", slug, "manifest.json"));
    const files = starter();
    const renamed = (name, attrs) =>
      files.set(
        name,
        Buffer.from(`${JSON.stringify({ ...JSON.parse(files.get(name)), ...attrs }, null, 2)}\n`),
      );
    renamed("package.json", { name: slug });
    renamed("manifest.json", {
      slug,
      name: slug,
      roomCode:
        arg("--room") ?? createHash("sha256").update(slug).digest("hex").slice(0, 8).toUpperCase(),
    });
    mkdirSync("miniapps", { recursive: true });
    assert.equal(realpathSync("miniapps"), resolve("miniapps"), "miniapps 必须为实体目录");
    const d = join("miniapps", slug);
    mkdirSync(d);
    try {
      for (const [name, data] of files) {
        mkdirSync(dirname(join(d, name)), { recursive: true });
        writeFileSync(join(d, name), data, { flag: "wx" });
      }
      safeBox(slug);
    } catch (error) {
      rmSync(d, { recursive: true, force: true });
      throw error;
    }
    return;
  }
  setContext(null);
  mkdirSync("miniapps", { recursive: true });
  assert(
    !lstatSync("miniapps").isSymbolicLink() && realpathSync("miniapps") === resolve("miniapps"),
    "miniapps 必须为实体目录且不允许符号链接",
  );
  const names = existsSync("miniapps") ? readdirSync("miniapps").sort() : [];
  const selected = all ? names : [slug];
  if (action === "install") {
    const frozen = flags.includes("--frozen");
    const boxes = selected.map((name) => {
      setContext(name, join("miniapps", name, "package.json"));
      return safeBox(name);
    });
    for (const { dir, deps } of boxes)
      if (deps.length) {
        const boxSlug = dir.split(/[\\/]/).pop();
        setContext(boxSlug, join("miniapps", boxSlug, "pnpm-lock.yaml"));
        pnpm(
          "--dir",
          `miniapps/${boxSlug}`,
          "install",
          "--ignore-workspace",
          ...(frozen ? ["--frozen-lockfile"] : []),
          "--ignore-scripts",
          "--config.node-linker=isolated",
          ...(flags.includes("--offline") ? ["--offline"] : []),
        );
      }
    return;
  }
  if (action === "guard") {
    const { inspectSource } = await import("./plugin-build.mjs");
    for (const s of selected) {
      setContext(s, join("miniapps", s, "manifest.json"));
      inspectSource(safeBox(s));
    }
    return;
  }
  for (const name of names) {
    setContext(name, join("miniapps", name, "manifest.json"));
    safeBox(name);
  }
  setContext(null);
  if (!existsSync("packages/sdk/dist/host.js") || !existsSync("packages/ui/dist/index.js"))
    pnpm("exec", "turbo", "run", "build", "--filter=@daydream/sdk", "--filter=@daydream/ui");
  const { MiniAppPluginManifestSchema, describePlugin, inspectWasm } = await import(
    "../packages/contracts/dist/index.js"
  );
  const rooms = new Set();
  assert(names.length <= 64, `小程序数量最多 64 个，当前 ${names.length} 个`);
  for (const name of names) {
    setContext(name, join("miniapps", name, "manifest.json"));
    assert(boxName(name), `miniapps/${name} 目录名不是合法 slug`);
    const m = MiniAppPluginManifestSchema.parse(
      JSON.parse(text(join("miniapps", name, "manifest.json"))),
    );
    assert(m.slug === name, `miniapps/${name}/manifest.json 的 slug 字段必须与目录名一致`);
    assert(
      !rooms.has(m.roomCode),
      `miniapps/${name}/manifest.json 的 roomCode ${m.roomCode} 与其他房间冲突`,
    );
    rooms.add(m.roomCode);
  }
  if (action === "registry") return;
  const { compileBox, inspectSource } = await import("./plugin-build.mjs");
  const entries = [];
  if (all && action === "build") {
    for (const d of ["dist-plugins", "dist-plugins-pack"])
      rmSync(resolve(d), { recursive: true, force: true });
  }
  if (all && action === "build" && !names.length) {
    mkdirSync("dist-plugins");
    mkdirSync("dist-plugins-pack");
    return;
  }
  if (!flags.includes("--delete"))
    for (const name of selected) {
      const manifestPath = join("miniapps", name, "manifest.json");
      setContext(name, manifestPath);
      const box = safeBox(name);
      const { dir } = box;
      inspectSource(box);
      const tsconfigPath = join(dir, "tsconfig.json");
      assert.deepEqual(
        JSON.parse(text(tsconfigPath)),
        compilerConfig,
        `miniapps/${name}/tsconfig.json 必须与 box-policy.mjs 的 compilerConfig 完全一致`,
      );
      if (action === "check") {
        setContext(name, join(dir, "index.tsx"));
        execFileSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", dir, "--noEmit"], {
          stdio: "inherit",
        });
        continue;
      }
      const { code, css } = await compileBox(box);
      const manifest = text(manifestPath);
      const parsedManifest = MiniAppPluginManifestSchema.parse(JSON.parse(manifest));
      const wasmEntries = [];
      for (const file of box.wasmFiles ?? []) {
        setContext(name, file);
        const assetPath = relative(dir, file).split(sep).join("/");
        const bytes = new Uint8Array(readFileSync(file));
        const wasmMaxPages = inspectWasmAsset(
          inspectWasm,
          bytes,
          parsedManifest.wasiVersion,
          assetPath,
        );
        assert(
          WebAssembly.validate(bytes),
          `WASM 资源 ${assetPath} 未通过 WebAssembly.validate 校验`,
        );
        const sha256 = createHash("sha256").update(bytes).digest("hex");
        wasmEntries.push({
          path: assetPath,
          bytes,
          sha256,
          length: bytes.length,
          wasmMaxPages,
        });
      }
      setContext(name, manifestPath);
      const wasmInputs = wasmEntries.map((entry) => ({
        path: entry.path,
        bytes: entry.bytes,
      }));
      const item = await describePlugin(
        manifest,
        code,
        css,
        wasmInputs.length > 0 ? wasmInputs : undefined,
      );
      const metaByPath = new Map((item.wasmAssets ?? []).map((asset) => [asset.path, asset]));
      const wasmAssets = wasmEntries.map((entry) => {
        const meta = metaByPath.get(entry.path);
        assert(meta, `WASM 资源 ${entry.path} 的元数据缺失`);
        assert(
          meta.sha256 === entry.sha256 &&
            meta.bytes === entry.length &&
            meta.wasmMaxPages === entry.wasmMaxPages,
          `WASM 资源 ${entry.path} 的摘要、字节数或内存页元数据不一致`,
        );
        return {
          path: entry.path,
          sha256: entry.sha256,
          bytes: entry.length,
          wasmMaxPages: entry.wasmMaxPages,
          base64: Buffer.from(entry.bytes).toString("base64"),
        };
      });
      // 发布目录仅阶段化 manifest/entry/css，WASM 调试包保留完整 wasmAssets 元数据。
      const publishItem = wasmInputs.length > 0 ? await describePlugin(manifest, code, css) : item;
      entries.push({ item: publishItem, manifest, code, css });
      const pack = join("dist-plugins-pack", name);
      mkdirSync(pack, { recursive: true });
      write(join(pack, `${name}.ddapp.json`), {
        item,
        manifest,
        code,
        css,
        ...(wasmAssets.length > 0 ? { wasmAssets } : {}),
      });
      console.log(name, item.entryBytes, item.cssBytes, item.releaseDir);
    }
  if (action === "check" || action === "pack") return;
  setContext(slug === "--all" ? null : slug);
  const { publish } = await import("./plugin-publish.mjs");
  const publishLive = action === "publish";
  const root = publishLive ? arg("--dir") : "dist-plugins";
  assert(root && (!publishLive || !all), "发布目录缺失或不允许发布 --all");
  const key = process.env.PLUGIN_SIGNING_PRIVATE_KEY_FILE;
  const digest = await publish({
    root,
    entries,
    full: !publishLive,
    seed: arg("--seed-from"),
    expected: arg("--expected-registry-sha256"),
    drop: flags.includes("--delete") ? slug : null,
    privateKey: key ? readFileSync(key) : null,
  });
  console.log("registry sha256", digest);
}

async function run() {
  const before = lock();
  try {
    await main();
  } catch (error) {
    console.error(formatError(error));
    process.exitCode = 1;
  } finally {
    try {
      assert.equal(lock(), before, "根目录 pnpm-lock.yaml 不得被修改");
    } catch (error) {
      console.error(formatError(error));
      process.exitCode = 1;
    }
  }
}

const command = parseCommand();
if (command === "run") {
  await run();
  if (action === "dev" && !process.exitCode) {
    let work = Promise.resolve();
    watch(join("miniapps", slug), { recursive: true }, () => {
      work = work.then(run);
    });
  }
}
