import * as runtime from "./spow-wasm_bg.js";
self.onmessage = async ({ data }) => {
  try {
    const response = await fetch("./spow-wasm_bg.wasm", { redirect: "error" });
    if (!response.ok) throw Error();
    const { instance } = await WebAssembly.instantiate(await response.arrayBuffer(), {
      "./spow-wasm_bg.js": runtime,
    });
    runtime.__wbg_set_wasm(instance.exports);
    instance.exports.__wbindgen_start();
    self.postMessage(runtime.pow_work_wasm(data) || "");
  } catch {
    self.postMessage("");
  }
};
