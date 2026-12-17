import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
} from "node:fs";
import { request } from "node:https";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { gzipSync } from "node:zlib";
import ts from "typescript";
import {
  CatalogTier1ItemSchema,
  ForgeBuildContextSchema,
  ForgePortableBuildOutputSchema,
  PackageTier2Schema,
  inspectWasm,
  parseWireJson,
  resolveCatalogMetadata,
} from "../../packages/contracts/dist/index.js";
import { parseLockedGraph } from "../../scripts/box-policy.mjs";
import { guardCompiledCss } from "../../scripts/check-guards.mjs";
import { inspectBundleAst } from "../../scripts/plugin-build.mjs";
import { fetchLockedTarballs } from "./npm-fetch.mjs";
import { WASM_COMPONENT_MAGIC, WASM_CORE_MAGIC, hasMagic } from "./wasi-compile.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const lock = JSON.parse(readFileSync(join(root, "deploy/images.lock.json")));
const digest = (b) => createHash("sha256").update(b).digest("hex");
const forbidden =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;
function inspectCode(source, filename) {
  assert(!forbidden.test(source));
  const scriptKind = /\.[cm]?js$/i.test(filename) ? ts.ScriptKind.JS : ts.ScriptKind.TSX;
  const tree = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, scriptKind);
  assert.equal(tree.parseDiagnostics.length, 0);
  function check(node) {
    if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) {
      assert(!forbidden.test(node.text));
      assert(
        !/(?:#[\da-f]{3,8}\b|(?:rgb|hsl)a?\s*\(|font-weight:\s*(?:bold|[789]00))/i.test(node.text),
      );
    }
    ts.forEachChild(node, check);
  }
  check(tree);
}
function inspectSource(dir) {
  let rootDeps = [];
  function visit(base, rootLevel) {
    const names = readdirSync(base);
    if (names.includes("package.json")) {
      const pkg = parseWireJson(readFileSync(join(base, "package.json"), "utf8"));
      const lock = names.includes("pnpm-lock.yaml")
        ? readFileSync(join(base, "pnpm-lock.yaml"), "utf8")
        : undefined;
      const deps = parseLockedGraph(pkg, lock).directDeps;
      if (rootLevel) rootDeps = deps;
    }
    for (const f of names) {
      assert(![".git", ".npmrc", ".env", ".ssh", "node_modules"].includes(f));
      const path = join(base, f);
      const st = lstatSync(path);
      assert(!st.isSymbolicLink());
      if (st.isDirectory()) visit(path, false);
      else {
        assert(st.isFile() && st.nlink === 1);
        if (/\.[cm]?[jt]sx?$/.test(f)) inspectCode(readFileSync(path, "utf8"), f);
      }
    }
  }
  visit(dir, true);
  return rootDeps;
}
// Resolve only the immutable event commit. No hooks, filters, submodules,
// credentials or .git metadata enter the bind mount.
export async function buildEvent(env) {
  const {
    GIT_ORIGIN: origin,
    GIT_INTERNAL_ORIGIN: rawInternal,
    GITHUB_REPOSITORY: repo,
    GITHUB_SHA: sha,
    SOURCE_TOKEN: token,
  } = env;
  const url = new URL(origin);
  assert(url.protocol === "https:" && url.origin === origin);
  const internal = rawInternal ?? origin;
  const internalUrl = new URL(internal);
  assert(
    ["http:", "https:"].includes(internalUrl.protocol) &&
      internalUrl.origin === internal &&
      !internalUrl.username &&
      !internalUrl.password &&
      !internalUrl.search &&
      !internalUrl.hash,
  );
  assert(/^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/i.test(repo) && !repo.includes(".."));
  assert(
    /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(sha) && typeof token === "string" && token.length > 0,
  );
  const work = mkdtempSync(join(tmpdir(), "source-"));
  const tree = join(work, "tree");
  const gitEnv = {
    PATH: process.env.PATH,
    HOME: work,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
    GIT_ALLOW_PROTOCOL: internalUrl.protocol.slice(0, -1),
    GIT_SSL_CAINFO: process.env.GIT_SSL_CAINFO,
  };
  function git(args, extra = {}) {
    return execFileSync(
      "git",
      ["-c", "core.hooksPath=/dev/null", "-c", "http.followRedirects=false", ...args],
      {
        env: { ...gitEnv, ...extra },
        cwd: work,
        maxBuffer: 1048576,
        timeout: 60000,
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
  }
  try {
    mkdirSync(tree, { mode: 0o755 });
    git(["init", "--bare", `--object-format=${sha.length === 40 ? "sha1" : "sha256"}`, "."]);
    git(
      [
        "fetch",
        "--depth=1",
        "--no-tags",
        "--no-recurse-submodules",
        `${internal}/${repo}.git`,
        sha,
      ],
      {
        GIT_CONFIG_COUNT: "1",
        GIT_CONFIG_KEY_0: "http.extraHeader",
        GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`,
      },
    );
    assert.equal(git(["rev-parse", "--verify", "FETCH_HEAD^{commit}"]).toString().trim(), sha);
    const paths = new TextDecoder("utf-8", { fatal: true })
      .decode(git(["ls-tree", "-r", "-z", "-l", sha]))
      .split("\0");
    assert(paths.pop() === "" && paths.length <= 4096);
    let size = 0;
    for (const row of paths) {
      const m = /^100(?:644|755) blob [0-9a-f]+ +([0-9]+)\t([^\r\n\t]+)$/.exec(row);
      assert(
        m?.[2]
          .split("/")
          .every((p) => p && p !== "." && p !== ".." && !/^\.git(?:$|attributes|modules)/i.test(p)),
      );
      size += Number(m[1]);
      assert(size <= 16777216);
    }
    git(["read-tree", sha]);
    git([`--work-tree=${tree}`, "checkout-index", "--all", `--prefix=${tree}/`]);
    chmodSync(tree, 0o755);
    for (const rel of readdirSync(tree, { recursive: true })) {
      const file = join(tree, rel);
      const st = lstatSync(file);
      assert(!st.isSymbolicLink());
      chmodSync(file, st.isDirectory() ? 0o755 : 0o644);
    }
    assert.equal(
      digest(readFileSync(join(tree, ".forgejo/workflows/release.yml"))),
      digest(readFileSync(join(root, "deploy/forgejo/release.yml"))),
    );
    return await isolatedBuild(tree, env);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
export async function isolatedBuild(directory, env = process.env) {
  const source = realpathSync(directory);
  assert(!source.includes(","));
  assert.equal(process.getuid() === 0, false);
  assert.equal(
    execFileSync("podman", ["info", "--format", "{{.Host.Security.Rootless}}"], {
      encoding: "utf8",
    }).trim(),
    "true",
  );
  const builderDigest = env.BUILDER_IMAGE_DIGEST;
  assert(/^sha256:[a-f0-9]{64}$/.test(builderDigest ?? ""));
  const builderImage = env.BUILDER_IMAGE || "daydream-hotel-builder:1.2.0";
  const metadata = JSON.parse(
    execFileSync("podman", ["image", "inspect", builderImage], { encoding: "utf8" }),
  )[0];
  assert(typeof metadata.Id === "string" && /^(?:sha256:)?[a-f0-9]{64}$/.test(metadata.Id));
  const normalizedId = metadata.Id.startsWith("sha256:") ? metadata.Id : `sha256:${metadata.Id}`;
  assert.equal(normalizedId, builderDigest);
  assert(Array.isArray(metadata.RootFS?.Layers));
  assert.equal(metadata.RootFS.Layers.length, lock.node.diffIds.length + 1);
  assert.deepEqual(metadata.RootFS.Layers.slice(0, lock.node.diffIds.length), lock.node.diffIds);
  assert.equal(metadata.Config?.User, "65534:65534");
  const deps = inspectSource(source);
  const name = `build-${randomUUID()}`;
  let tarballDir;
  let proc;
  let timer;
  let aborted = false;
  try {
    const mounts = [];
    if (deps.length > 0) {
      tarballDir = mkdtempSync(join(tmpdir(), "tarballs-"));
      await fetchLockedTarballs(source, tarballDir, env);
      mounts.push("--mount", `type=bind,src=${realpathSync(tarballDir)},target=/tarballs,ro`);
    }
    const args = [
      "run",
      "--rm",
      "--pull=never",
      "--name",
      name,
      "--network=none",
      "--memory=1024m",
      "--memory-swap=1024m",
      "--cpus=1.0",
      "--pids-limit=128",
      "--read-only",
      "--user",
      "65534:65534",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      "--tmpfs",
      "/tmp:rw,noexec,nosuid,size=128m",
      "--tmpfs",
      "/out:rw,noexec,nosuid,size=16m,mode=1777",
      "--mount",
      `type=bind,src=${source},target=/src,ro`,
      ...mounts,
      "--workdir",
      "/src",
      "--log-driver=none",
      builderImage,
    ];
    // stdout is the sole output channel. No writable host mounts or engine socket.
    proc = spawn("podman", args, { stdio: ["ignore", "pipe", "pipe"] });
    let n = 0;
    let log = 0;
    const chunks = [];
    function kill() {
      aborted = true;
      proc.kill("SIGKILL");
    }
    timer = setTimeout(kill, 300000);
    proc.stdout.on("data", (b) => {
      n += b.length;
      if (n > 16777216) kill();
      else chunks.push(b);
    });
    proc.stderr.on("data", (b) => {
      log += b.length;
      if (log > 4194304) kill();
    });
    assert.equal(
      await new Promise((resolvePromise, reject) => {
        proc.on("close", resolvePromise);
        proc.on("error", reject);
      }),
      0,
    );
    assert(!aborted);
    const output = Buffer.concat(chunks);
    Object.defineProperty(output, "builderDigest", { value: builderDigest, enumerable: false });
    return output;
  } finally {
    if (timer) clearTimeout(timer);
    if (aborted && proc) execFileSync("podman", ["rm", "-f", "--ignore", name], { timeout: 10000 });
    if (tarballDir) rmSync(tarballDir, { recursive: true, force: true });
  }
}
export async function lowerComponent(component) {
  const { transpile } = await import("@bytecodealliance/jco");
  const output = await transpile(component, {
    name: "compute",
    instantiation: "async",
    base64Cutoff: 0,
    wasiShim: false,
  });
  // Reject adapters and resolve imports only against our static core ABI.
  // Never ship generated JS or execute a component-supplied adapter.
  const modules = Object.entries(output.files).filter(([name]) => name.endsWith(".wasm"));
  assert.equal(modules.length, 1);
  for (const path of output.imports)
    assert(
      /^wasi:(?:random\/random|clocks\/(?:monotonic-clock|wall-clock)|cli\/(?:environment|stdin|stdout|stderr|exit)|io\/(?:streams|error)|filesystem\/(?:preopens|types))(?:@0\.2\.\d+)?$/.test(
        path,
      ),
    );
  const core = modules[0][1];
  inspectWasm(core, "0.2");
  assert(WebAssembly.validate(core));
  return Buffer.from(core);
}
export async function freeze(bytes, context) {
  assert(bytes.length <= 16777216);
  const result = parseWireJson(new TextDecoder("utf8", { fatal: true }).decode(bytes));
  assert(result && typeof result === "object" && !Array.isArray(result));
  const portable = Object.hasOwn(result, "formatVersion");
  if (context !== undefined) assert(portable, "Portable build output required");
  let item;
  let manifestBase;
  let files;
  let wasiVersion;
  if (portable) {
    const output = ForgePortableBuildOutputSchema.parse(result);
    const ctx = ForgeBuildContextSchema.parse(context);
    const metadata = resolveCatalogMetadata(output.appManifest, ctx);
    item = metadata.item;
    manifestBase = metadata.manifestBase;
    wasiVersion = output.appManifest.wasiVersion ?? "none";
    files = output.files;
    const seen = new Set();
    let entries = 0;
    let styles = 0;
    for (const file of files) {
      assert(!seen.has(file.path), "Duplicate output path");
      seen.add(file.path);
      if (file.path === "entry.js") {
        assert.equal(file.kind, "js");
        entries++;
      } else if (file.path === "style.css") {
        assert.equal(file.kind, "css");
        styles++;
      } else {
        assert(metadata.expectedWasmOutputs.includes(file.path) && file.kind === "wasm");
      }
    }
    assert.equal(entries, 1);
    assert(styles <= 1);
    for (const outputPath of metadata.expectedWasmOutputs) assert(seen.has(outputPath));
    assert.equal(files.length, 1 + styles + metadata.expectedWasmOutputs.length);
  } else {
    item = CatalogTier1ItemSchema.parse({
      ...result.item,
      packageManifestDigest: "0".repeat(64),
      packageManifestSize: 1,
    });
    assert(
      result.manifest && typeof result.manifest === "object" && !Array.isArray(result.manifest),
    );
    assert(Array.isArray(result.files) && result.files.length > 0 && result.files.length <= 256);
    files = result.files;
    wasiVersion = result.manifest.wasiVersion;
  }
  const parts = [];
  const assets = [];
  let total = 0;
  for (const file of files) {
    const { path, kind } = file;
    let raw = Buffer.from(file.base64, "base64");
    assert.equal(raw.toString("base64"), file.base64);
    if (kind === "js") {
      const code = new TextDecoder("utf8", { fatal: true }).decode(raw);
      inspectBundleAst(code, path, { compiled: true });
      inspectCode(code, path);
    } else if (kind === "css") {
      assert(raw.length > 0);
      const css = new TextDecoder("utf8", { fatal: true }).decode(raw);
      await guardCompiledCss(css, path);
    } else if (kind === "wasm") {
      assert(wasiVersion === "0.2" || wasiVersion === "preview1");
      if (wasiVersion === "0.2") {
        if (hasMagic(raw, WASM_COMPONENT_MAGIC)) raw = await lowerComponent(raw);
        else assert(hasMagic(raw, WASM_CORE_MAGIC));
        inspectWasm(raw, "0.2");
      } else {
        assert(hasMagic(raw, WASM_CORE_MAGIC));
        inspectWasm(raw, "preview1");
      }
      assert(WebAssembly.validate(raw));
    }
    const a = { path, kind, size: raw.length, sha256: digest(raw) };
    if (kind === "wasm") a.wasmMaxPages = inspectWasm(raw, wasiVersion);
    assets.push(a);
    total += a.size;
    parts.push(raw);
  }
  const manifest = PackageTier2Schema.parse({
    ...(portable ? manifestBase : result.manifest),
    assets,
  });
  if (!portable) {
    for (const field of [
      "sourceId",
      "localAppUuid",
      "version",
      "platforms",
      "formFactors",
      "capabilities",
      "wasiVersion",
      "sdkRange",
    ])
      assert.deepEqual(item[field], manifest[field]);
  }
  const pack = Buffer.concat([Buffer.from(`${JSON.stringify({ item, manifest })}\n`), ...parts]);
  assert(pack.length <= 8388608);
  const data = gzipSync(pack);
  assert(data.length <= 4194304);
  return {
    data,
    artifact_sha256_map: Object.fromEntries(assets.map((a) => [a.path, a.sha256])),
    total_bytes: total,
    base_image_digest: context?.builderDigest ?? bytes.builderDigest ?? lock.node.manifestDigest,
  };
}
export function fetchBuildContext(ingest, jwt, serviceToken) {
  return new Promise((resolvePromise, reject) => {
    const req = request(
      new URL("/api/v1/internal/catalog/build-context", ingest),
      {
        method: "GET",
        signal: AbortSignal.timeout(10000),
        headers: { Authorization: `Bearer ${jwt}`, "X-Catalog-Service": serviceToken },
      },
      (res) => {
        let settled = false;
        const chunks = [];
        let length = 0;
        const done = (error, value) => {
          if (settled) return;
          settled = true;
          if (error) reject(error);
          else resolvePromise(value);
        };
        res.on("error", (error) => done(error));
        if (res.statusCode !== 200) {
          res.resume();
          done(Error(`Build context rejected ${res.statusCode}`));
          return;
        }
        if (res.headers["content-encoding"] !== undefined) {
          res.resume();
          done(Error("Build context content encoding"));
          return;
        }
        if (Number(res.headers["content-length"] ?? 0) > 65536) {
          res.resume();
          done(Error("Build context too large"));
          return;
        }
        res.on("data", (chunk) => {
          length += chunk.length;
          if (length > 65536) {
            res.destroy();
            done(Error("Build context too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (!res.complete) {
            done(Error("Build context incomplete"));
            return;
          }
          try {
            const context = ForgeBuildContextSchema.parse(
              parseWireJson(
                new TextDecoder("utf8", { fatal: true }).decode(Buffer.concat(chunks, length)),
              ),
            );
            done(null, context);
          } catch (error) {
            done(error);
          }
        });
      },
    );
    req.on("error", (error) => reject(error));
    req.end();
  });
}
export async function submit(env) {
  assert(/^sha256:[a-f0-9]{64}$/.test(env.BUILDER_IMAGE_DIGEST ?? ""));
  const origin = new URL(env.GIT_ORIGIN);
  const url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL);
  assert.equal(origin.protocol, "https:");
  assert.equal(url.origin, env.GIT_ORIGIN);
  assert(url.pathname.startsWith("/api/actions/") && !url.username && !url.password);
  const internal = env.GIT_INTERNAL_ORIGIN ?? env.GIT_ORIGIN;
  const internalUrl = new URL(internal);
  assert(
    ["http:", "https:"].includes(internalUrl.protocol) &&
      internalUrl.origin === internal &&
      !internalUrl.username &&
      !internalUrl.password &&
      !internalUrl.search &&
      !internalUrl.hash,
  );
  const ingest = new URL(env.INGEST_ORIGIN);
  assert(
    ingest.origin === env.INGEST_ORIGIN &&
      ingest.protocol === "https:" &&
      env.INGEST_SERVICE_TOKEN?.length >= 32,
  );
  const output = await buildEvent(env);
  url.searchParams.set("audience", "daydream-package-ingest");
  const tokenUrl =
    internal === env.GIT_ORIGIN ? url : new URL(`${internal}${url.pathname}${url.search}`);
  const response = await fetch(tokenUrl, {
    redirect: "error",
    headers: { Authorization: `Bearer ${env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
    signal: AbortSignal.timeout(5000),
  });
  assert(response.ok);
  const { value } = await response.json();
  assert(typeof value === "string" && value.length > 0);
  const context = await fetchBuildContext(ingest, value, env.INGEST_SERVICE_TOKEN);
  assert(
    context.builderDigest === env.BUILDER_IMAGE_DIGEST &&
      output.builderDigest === context.builderDigest,
  );
  const { data } = await freeze(output, context);
  // Native service transport. Never send browser headers to the internal listener.
  await new Promise((resolvePromise, reject) => {
    const req = request(
      new URL("/api/v1/internal/catalog/provenance-drafts", ingest),
      {
        method: "POST",
        signal: AbortSignal.timeout(60000),
        headers: {
          Authorization: `Bearer ${value}`,
          "X-Catalog-Service": env.INGEST_SERVICE_TOKEN,
          "Content-Type": "application/octet-stream",
          "Content-Length": data.length,
        },
      },
      (res) => {
        res.resume();
        res.on("error", reject);
        res.on("end", () =>
          res.statusCode === 202
            ? resolvePromise()
            : reject(Error(`Ingest rejected ${res.statusCode}`)),
        );
      },
    );
    req.on("error", reject);
    req.end(data);
  });
}
if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url)
  await submit(process.env);
