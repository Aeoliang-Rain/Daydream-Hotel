// Only a verified, bounded module enters this dedicated worker. The guest
// has a separate QuickJS heap with no native callbacks or module resolver.
import variant from "@jitl/quickjs-wasmfile-release-sync";
import wasm from "@jitl/quickjs-wasmfile-release-sync/wasm?url";
import { newQuickJSWASMModuleFromVariant, newVariant } from "quickjs-emscripten-core";
async function create(source: string) {
  const engine = await newQuickJSWASMModuleFromVariant(
    newVariant(variant, { wasmLocation: new URL(wasm, location.href).href }),
  );
  const runtime = engine.newRuntime();
  runtime.setMemoryLimit(8 * 1024 * 1024);
  runtime.setMaxStackSize(256 * 1024);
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
  run(`${source}\n;"true"`);
  return (method: string, args: unknown[]) => {
    if (!["view", "interact", "invoke", "snapshot", "connect", "receive", "visit"].includes(method))
      throw Error("UNKNOWN_METHOD");
    const data = JSON.stringify(args);
    if (data.length > 65536) throw Error("INPUT_LIMIT");
    return run(`JSON.stringify(Dream.${method}(...JSON.parse(${JSON.stringify(data)})))`);
  };
}
let active: ReturnType<typeof create> | undefined;
const port = globalThis as unknown as {
  postMessage: (value: unknown) => void;
  onmessage: (e: MessageEvent) => void;
};
port.onmessage = async ({ data }) => {
  const { id, method, args } = data;
  try {
    if (method === "init") {
      if (active) throw Error("ALREADY_ACTIVE");
      active = create(args[0]);
      await active;
      port.postMessage({ id, result: true });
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
