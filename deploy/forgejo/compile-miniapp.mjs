import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import {
  ForgePortableBuildOutputSchema,
  parseWireJson,
  validateForgeManifest,
} from "../../packages/contracts/dist/index.js";
import { parseLockedGraph, sourceFile } from "../../scripts/box-policy.mjs";
import { compileBox } from "../../scripts/plugin-build.mjs";
import { materializeDeps } from "./materialize-deps.mjs";
import { compileWasiModules } from "./wasi-compile.mjs";

const LICENSE_SHA256 = "613830ba7d7724e761c445f06458c9a747d27008499f8d5d500c283985ed792f";
const RELEASE_WORKFLOW_SHA256 = "f64f0e4926383c9777a4b65251ac03401ba03ba74a7c4fdb20531360bc3be52d";
const FORBIDDEN_DOT = new Set([".git", ".gitattributes", ".gitmodules", ".npmrc", ".env", ".ssh"]);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const decode = (bytes) => new TextDecoder("utf-8", { fatal: true }).decode(bytes);
const readText = (file) => decode(readFileSync(file));

export function assertSandboxIsolation() {
  const read = (name) => readFileSync(`/sys/fs/cgroup/${name}`, "utf8").trim();
  const [quota, period] = read("cpu.max").split(" ").map(Number);
  if (
    process.getuid() !== 65534 ||
    quota / period !== 1 ||
    read("memory.max") !== "1073741824" ||
    read("memory.swap.max") !== "0" ||
    read("pids.max") !== "128"
  )
    throw Error("Isolation required");
}

function ordinaryFile(file, root) {
  assert(file.startsWith(root + sep), "Unexpected path");
  const stat = lstatSync(file);
  assert(!stat.isSymbolicLink() && stat.isFile() && stat.nlink === 1, "Unexpected file");
  assert(realpathSync(file) === file, "Unexpected link");
}

export async function compileMiniAppTree(sourceDir, options = {}) {
  const dir = realpathSync(sourceDir);
  const rootStat = lstatSync(dir);
  assert(rootStat.isDirectory() && !rootStat.isSymbolicLink());
  const sources = [];
  const rootBuild = join(dir, "build.mjs");
  function checkReleaseWorkflow(directory) {
    assert.deepEqual(readdirSync(directory).sort(), ["workflows"]);
    const workflows = join(directory, "workflows");
    const workflowsStat = lstatSync(workflows);
    assert(workflowsStat.isDirectory() && !workflowsStat.isSymbolicLink());
    assert.deepEqual(readdirSync(workflows).sort(), ["release.yml"]);
    const release = join(workflows, "release.yml");
    ordinaryFile(release, dir);
    assert.equal(sha256(readFileSync(release)), RELEASE_WORKFLOW_SHA256);
  }
  function scan(base, root = false) {
    for (const name of readdirSync(base).sort()) {
      const path = join(base, name);
      const stat = lstatSync(path);
      assert(!stat.isSymbolicLink(), "Unexpected symlink");
      if (name.startsWith(".")) {
        assert(!FORBIDDEN_DOT.has(name), "Forbidden dot entry");
        if (root && name === ".gitignore") {
          assert(stat.isFile() && stat.nlink === 1);
          continue;
        }
        if (root && name === ".forgejo") {
          assert(stat.isDirectory());
          checkReleaseWorkflow(path);
          continue;
        }
        assert.fail("Unexpected dot entry");
      }
      if (name === "node_modules") {
        assert.fail("Forbidden directory");
      }
      if (stat.isDirectory()) {
        assert(!/^(?:server|api|backend)$/i.test(name), "Forbidden directory");
        scan(path);
        continue;
      }
      assert(stat.isFile() && stat.nlink === 1, "Unexpected entry");
      if (sourceFile(path) && path !== rootBuild) sources.push(path);
    }
  }
  scan(dir, true);
  for (const name of ["LICENSE", "index.tsx", "manifest.json", "package.json"]) {
    const file = join(dir, name);
    ordinaryFile(file, dir);
  }
  const license = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    readFileSync(join(dir, "LICENSE")),
  );
  assert.equal(sha256(Buffer.from(license.replaceAll("\r\n", "\n"))), LICENSE_SHA256);
  assert(sources.includes(join(dir, "index.tsx")));
  const pkg = parseWireJson(readText(join(dir, "package.json")));
  const lockPath = join(dir, "pnpm-lock.yaml");
  const lock = existsSync(lockPath) ? readText(lockPath) : undefined;
  const deps = parseLockedGraph(pkg, lock).directDeps;
  const appManifest = validateForgeManifest(parseWireJson(readText(join(dir, "manifest.json"))));
  let depsOptions = {};
  if (deps.length > 0) {
    const materialized = materializeDeps(
      dir,
      options.tarballDir ?? "/tarballs",
      options.depsStageDir ?? "/tmp/deps",
    );
    assert(materialized);
    depsOptions = { depsRoot: materialized.depsRoot, depsStoreRoot: materialized.depsStoreRoot };
  }
  const { code, css } = await compileBox({ dir, deps, sources }, depsOptions);
  const wasmFiles = await compileWasiModules(dir, appManifest);
  const files = [{ path: "entry.js", kind: "js", base64: Buffer.from(code).toString("base64") }];
  if (css.length > 0)
    files.push({ path: "style.css", kind: "css", base64: Buffer.from(css).toString("base64") });
  files.push(...wasmFiles);
  return ForgePortableBuildOutputSchema.parse({ formatVersion: 1, appManifest, files });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  assertSandboxIsolation();
  process.stdout.write(JSON.stringify(await compileMiniAppTree("/src")));
}
