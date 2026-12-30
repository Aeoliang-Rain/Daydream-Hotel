// Only a verified, bounded module enters this dedicated worker. The guest
// has a separate QuickJS heap with no native callbacks or module resolver.
import variant from "@jitl/quickjs-wasmfile-release-sync";
import wasm from "@jitl/quickjs-wasmfile-release-sync/wasm?url";
import {
  type QuickJSWASMModule,
  newQuickJSWASMModuleFromVariant,
  newVariant,
} from "quickjs-emscripten-core";

const ALLOWED_METHODS = ["view", "interact", "invoke", "snapshot", "connect", "receive", "visit"];

const HEAP_BYTES = 8 * 1024 * 1024;
const STACK_BYTES = 256 * 1024;
let enginePromise: Promise<QuickJSWASMModule> | undefined;

function getEngine(): Promise<QuickJSWASMModule> {
  if (!enginePromise) {
    enginePromise = newQuickJSWASMModuleFromVariant(
      newVariant(variant, { wasmLocation: new URL(wasm, location.href).href }),
    );
  }
  return enginePromise;
}

function buildRunner(engine: QuickJSWASMModule, source: string) {
  const runtime = engine.newRuntime();
  runtime.setMemoryLimit(HEAP_BYTES);
  runtime.setMaxStackSize(STACK_BYTES);
  let deadline = 0;
  runtime.setInterruptHandler(() => performance.now() > deadline);
  const context = runtime.newContext();
  function run(code: string) {
    deadline = performance.now() + 150;
    const v = context.evalCode(code, "dream.js", { type: "global" });
    if (v.error) {
      v.error.dispose();
      throw Error(performance.now() >= deadline ? "EXECUTION_TIMEOUT" : "SCRIPT_ERROR");
    }
    try {
      if (context.typeof(v.value) !== "string") throw Error("INVALID_OUTPUT");
      const text = context.getString(v.value);
      if (text.length > 65536) throw Error("RESULT_LIMIT");
      return JSON.parse(text);
    } finally {
      v.value.dispose();
    }
  }
  const dispose = () => {
    context.dispose();
    runtime.dispose();
  };
  try {
    run(`${source}\n;"true"`);
  } catch (error) {
    dispose();
    throw error;
  }
  return {
    invoke(method: string, args: unknown[]) {
      if (!ALLOWED_METHODS.includes(method)) throw Error("UNKNOWN_METHOD");
      const data = JSON.stringify(args);
      if (data.length > 65536) throw Error("INPUT_LIMIT");
      // Frontends can defer their first request to a user action. Only
      // connect is optional. A declared hook must execute and return data.
      if (method === "connect" && run("JSON.stringify(typeof Dream.connect)") === "undefined")
        return {};
      return run(`JSON.stringify(Dream.${method}(...JSON.parse(${JSON.stringify(data)})))`);
    },
    dispose,
  };
}

async function create(source: string) {
  const engine = await getEngine();
  // Warm the common bundle syntax (export getters, iteration, object spread
  // and a parsed view pattern) before lazy WASM compilation can consume a
  // guest's first interrupt budget. Only this fixed module runs in the
  // disposable VM. buildRunner still starts a fresh, timed runtime.
  const probe = `var Dream = (() => {
  const api = {
    view: id => /^item-[0-9]+$/.test(id) ? id : "",
    connect: row => ({ ...row }),
  };
  const out = {};
  for (const key of Object.keys(api)) Object.defineProperty(out, key, { get: () => api[key] });
  return out;
})();
JSON.stringify(Dream.connect({ value: 1 }))`;
  const ready = engine.evalCode(probe, {
    memoryLimitBytes: HEAP_BYTES,
    maxStackSizeBytes: STACK_BYTES,
  });
  if (ready !== '{"value":1}') throw Error("ENGINE_ERROR");
  return buildRunner(engine, source).invoke;
}

async function runIsolated(source: string, method: string, args: unknown[]) {
  if (method !== "visit") throw Error("UNKNOWN_METHOD");
  const engine = await getEngine();
  const runner = buildRunner(engine, source);
  try {
    return runner.invoke(method, args);
  } finally {
    runner.dispose();
  }
}

let active: ReturnType<typeof create> | undefined;
let isolatedOnly = false;
const port = globalThis as unknown as {
  postMessage: (value: unknown) => void;
  onmessage: (e: MessageEvent) => void;
};
port.onmessage = async ({ data }) => {
  const { id, method, args } = data;
  try {
    if (method === "init") {
      if (active || isolatedOnly) throw Error("ALREADY_ACTIVE");
      active = create(args[0]);
      await active;
      port.postMessage({ id, result: true });
    } else if (method === "runIsolated") {
      if (active) throw Error("ALREADY_ACTIVE");
      isolatedOnly = true;
      const [source, targetMethod, targetArgs] = args as [string, string, unknown[]];
      const result = await runIsolated(source, targetMethod, targetArgs);
      port.postMessage({ id, result });
    } else {
      const invoke = await active;
      if (!invoke) throw Error("NO_MODULE");
      port.postMessage({ id, result: invoke(method, args) });
    }
  } catch (e) {
    const reason = e instanceof Error ? e.message : "";
    port.postMessage({
      id,
      error: ["EXECUTION_TIMEOUT", "RESULT_LIMIT", "INPUT_LIMIT", "INVALID_OUTPUT"].includes(reason)
        ? reason
        : "SCRIPT_ERROR",
    });
  }
};
