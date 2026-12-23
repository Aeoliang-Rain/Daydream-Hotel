import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, readdirSync } from "node:fs";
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
import { WASM_CORE_MAGIC, hasMagic } from "./wasi-compile.mjs";

const root = fileURLToPath(new URL("../..", import.meta.url));
const lock = JSON.parse(readFileSync(join(root, "deploy/images.lock.json")));
const digest = (b) => createHash("sha256").update(b).digest("hex");
const forbidden =
  /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20e3|\ufe0f/u;

export function inspectCode(source, filename) {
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

export function inspectSource(dir) {
  let rootDeps = [];
  function visit(base, rootLevel) {
    const names = readdirSync(base);
    if (names.includes("package.json")) {
      const pkg = parseWireJson(readFileSync(join(base, "package.json"), "utf8"));
      const lockText = names.includes("pnpm-lock.yaml")
        ? readFileSync(join(base, "pnpm-lock.yaml"), "utf8")
        : undefined;
      const deps = parseLockedGraph(pkg, lockText).directDeps;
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

export async function freezeCore(bytes, context) {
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
    const raw = Buffer.from(file.base64, "base64");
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
      // Core WASM only: component lowering runs inside the offline builder container.
      assert(hasMagic(raw, WASM_CORE_MAGIC), "Core WASM required");
      inspectWasm(raw, wasiVersion);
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

async function readStdinBounded(limitBytes) {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    total += chunk.length;
    if (total > limitBytes) throw Error("Worker input too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const op = process.argv[2];
  try {
    const raw = await readStdinBounded(24 * 1024 * 1024);
    const req = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
    if (op === "inspect-source") {
      assert(typeof req.dir === "string" && req.dir.length > 0);
      const deps = inspectSource(req.dir);
      process.stdout.write(JSON.stringify({ ok: true, deps }));
    } else if (op === "freeze") {
      assert(typeof req.bytesBase64 === "string");
      const bytes = Buffer.from(req.bytesBase64, "base64");
      if (typeof req.builderDigest === "string") {
        Object.defineProperty(bytes, "builderDigest", {
          value: req.builderDigest,
          enumerable: false,
        });
      }
      const frozen = await freezeCore(bytes, req.context);
      process.stdout.write(
        JSON.stringify({
          ok: true,
          dataBase64: frozen.data.toString("base64"),
          artifact_sha256_map: frozen.artifact_sha256_map,
          total_bytes: frozen.total_bytes,
          base_image_digest: frozen.base_image_digest,
        }),
      );
    } else {
      throw Error(`Unsupported worker op: ${op}`);
    }
  } catch (error) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: error?.message ?? "Verification failed" }),
    );
    process.exitCode = 1;
  }
}
