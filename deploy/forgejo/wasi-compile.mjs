import assert from "node:assert/strict";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { resolve, sep } from "node:path";
import { inspectWasm } from "../../packages/contracts/dist/index.js";

export const WASM_CORE_MAGIC = Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0]);
export const WASM_COMPONENT_MAGIC = Uint8Array.from([0, 97, 115, 109, 13, 0, 1, 0]);
const emoji = /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}]|\u20E3|\uFE0F/u;
const MAX_WASM_BYTES = 4194304;
const MAX_WAT_BYTES = 2097152;

export function hasMagic(bytes, magic) {
  if (
    !bytes ||
    !magic ||
    typeof bytes.length !== "number" ||
    typeof magic.length !== "number" ||
    bytes.length < magic.length
  )
    return false;
  for (let index = 0; index < magic.length; index++) {
    if (bytes[index] !== magic[index]) return false;
  }
  return true;
}

export async function lowerComponent(component) {
  assert(hasMagic(component, WASM_COMPONENT_MAGIC));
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
  assert(hasMagic(core, WASM_CORE_MAGIC));
  inspectWasm(core, "0.2");
  assert(WebAssembly.validate(core));
  return Buffer.from(core);
}

export async function compileWasiModules(sourceDir, manifest) {
  const version = manifest.wasiVersion ?? "none";
  if (version === "none") {
    assert(!manifest.wasi);
    return [];
  }
  assert(version === "0.2" || version === "preview1");
  assert(manifest.wasi?.modules?.length === 1);
  const root = realpathSync(sourceDir);
  const files = [];
  let total = 0;
  for (const mod of manifest.wasi.modules) {
    assert(mod && typeof mod === "object");
    assert(
      typeof mod.output === "string" &&
        /^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/.test(mod.output),
    );
    const entry = resolve(root, mod.entry);
    assert(entry.startsWith(root + sep));
    const stat = lstatSync(entry);
    assert(!stat.isSymbolicLink() && stat.isFile() && stat.nlink === 1);
    assert(realpathSync(entry) === entry);
    let wasmBytes;
    if (mod.kind === "wat") {
      const bytes = readFileSync(entry);
      assert(bytes.length >= 1 && bytes.length <= MAX_WAT_BYTES);
      const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      assert(!emoji.test(source));
      const { parse } = await import("@bytecodealliance/jco");
      const parsed = await parse(source);
      assert(parsed instanceof Uint8Array);
      wasmBytes = Buffer.from(parsed);
    } else {
      assert.equal(mod.kind, "wasm");
      const bytes = readFileSync(entry);
      assert(bytes.length >= 8 && bytes.length <= MAX_WASM_BYTES);
      wasmBytes = bytes;
    }
    assert(wasmBytes.length <= MAX_WASM_BYTES);
    if (version === "preview1") {
      assert(hasMagic(wasmBytes, WASM_CORE_MAGIC));
    } else if (hasMagic(wasmBytes, WASM_COMPONENT_MAGIC)) {
      wasmBytes = await lowerComponent(wasmBytes);
      assert(wasmBytes.length <= MAX_WASM_BYTES);
    } else {
      assert(hasMagic(wasmBytes, WASM_CORE_MAGIC));
    }
    total += wasmBytes.length;
    assert(total <= MAX_WASM_BYTES);
    files.push({
      path: mod.output,
      kind: "wasm",
      base64: Buffer.from(wasmBytes).toString("base64"),
    });
  }
  return files;
}
