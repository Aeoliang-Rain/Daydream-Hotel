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
import { join, resolve } from "node:path";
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
async function main() {
  const all = slug === "--all";
  assert(all || boxName(slug));
  if (action === "new" && !all) {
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
    assert.equal(realpathSync("miniapps"), resolve("miniapps"));
    const d = join("miniapps", slug);
    mkdirSync(d);
    try {
      for (const [name, data] of files) writeFileSync(join(d, name), data, { flag: "wx" });
      safeBox(slug);
    } catch (error) {
      rmSync(d, { recursive: true, force: true });
      throw error;
    }
    return;
  }
  mkdirSync("miniapps", { recursive: true });
  assert(
    !lstatSync("miniapps").isSymbolicLink() && realpathSync("miniapps") === resolve("miniapps"),
  );
  const names = existsSync("miniapps") ? readdirSync("miniapps").sort() : [];
  const selected = all ? names : [slug];
  if (action === "install") {
    const boxes = selected.map(safeBox);
    for (const { dir, deps } of boxes)
      if (deps.length)
        pnpm(
          "--dir",
          `miniapps/${dir.split(/[\\/]/).pop()}`,
          "install",
          "--ignore-workspace",
          "--frozen-lockfile",
          "--ignore-scripts",
          "--config.node-linker=isolated",
          ...(flags.includes("--offline") ? ["--offline"] : []),
        );
    return;
  }
  if (action === "guard") {
    const { inspectSource } = await import("./plugin-build.mjs");
    for (const s of selected) inspectSource(safeBox(s));
    return;
  }
  for (const name of names) safeBox(name);
  if (!existsSync("packages/sdk/dist/host.js") || !existsSync("packages/ui/dist/index.js"))
    pnpm("exec", "turbo", "run", "build", "--filter=@daydream/sdk", "--filter=@daydream/ui");
  const { MiniAppPluginManifestSchema, describePlugin } = await import(
    "../packages/contracts/dist/index.js"
  );
  const rooms = new Set();
  assert(names.length <= 64);
  for (const name of names) {
    assert(boxName(name));
    const m = MiniAppPluginManifestSchema.parse(
      JSON.parse(text(join("miniapps", name, "manifest.json"))),
    );
    assert(m.slug === name && !rooms.has(m.roomCode));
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
      const box = safeBox(name);
      const { dir } = box;
      inspectSource(box);
      assert.deepEqual(JSON.parse(text(join(dir, "tsconfig.json"))), compilerConfig);
      if (action === "check") {
        execFileSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", dir, "--noEmit"], {
          stdio: "inherit",
        });
        continue;
      }
      const { code, css } = await compileBox(box);
      const manifest = text(join(dir, "manifest.json"));
      const item = await describePlugin(manifest, code, css);
      entries.push({ item, manifest, code, css });
      const pack = join("dist-plugins-pack", name);
      mkdirSync(pack, { recursive: true });
      write(join(pack, `${name}.ddapp.json`), { item, manifest, code, css });
      console.log(name, item.entryBytes, item.cssBytes, item.releaseDir);
    }
  if (action === "check" || action === "pack") return;
  const { publish } = await import("./plugin-publish.mjs");
  const publishLive = action === "publish";
  const root = publishLive ? arg("--dir") : "dist-plugins";
  assert(root && (!publishLive || !all));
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
const before = lock();
async function run() {
  try {
    await main();
  } catch (e) {
    console.error("Plugin check failed", e.code === "ENOENT" ? "missing input" : "validation");
    process.exitCode = 1;
  } finally {
    assert.equal(lock(), before);
  }
}
await run();
if (action === "dev" && !process.exitCode) {
  let work = Promise.resolve();
  watch(join("miniapps", slug), { recursive: true }, () => {
    work = work.then(run);
  });
}
